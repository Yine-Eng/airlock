package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Talks raw JSON-RPC to the real airlock process, the way a broken or hostile client could, and
 * checks that every kind of bad line gets the right answer and leaves the session working.
 *
 * <p>Without the inbound gate, any one of these lines would end the session for good: the SDK
 * stops reading and sends nothing back (MCP Java SDK issue #1172).
 */
class InboundGateE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final AtomicInteger NEXT_ID = new AtomicInteger(100);

    @TempDir
    static Path dir;

    private static Process airlock;
    private static OutputStream stdin;
    private static Path stderr;
    private static final BlockingQueue<String> STDOUT = new LinkedBlockingQueue<>();

    @BeforeAll
    static void start() throws Exception {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        String argFileRef = "@" + argFile.toString().replace('\\', '/');
        Path config = dir.resolve("airlock.yaml");
        Files.writeString(dir.resolve("policy.yaml"), """
                version: 1
                rules:
                  - { id: balances, tool: brokerage__get_balance, decision: allow }
                """);
        Files.writeString(config, """
                policy: policy.yaml
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, MockBrokerageServer.class.getName()));

        TestLock.lock(config);
        stderr = dir.resolve("airlock-stderr.log");
        airlock = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), "serve", "--config", config.toString())
                .redirectError(stderr.toFile())
                .start();
        stdin = airlock.getOutputStream();
        Thread reader = new Thread(() -> {
            try (BufferedReader out = new BufferedReader(new InputStreamReader(airlock.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = out.readLine()) != null) {
                    STDOUT.add(line);
                }
            } catch (IOException ignored) {
                // The process ended.
            }
        }, "airlock-stdout");
        reader.setDaemon(true);
        reader.start();

        send("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
                + "\"capabilities\":{},\"clientInfo\":{\"name\":\"raw-test\",\"version\":\"0\"}}}");
        assertThat(next()).contains("\"id\":1").contains("\"result\"");
        send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
    }

    @AfterAll
    static void stop() throws Exception {
        if (airlock != null) {
            stdin.close();
            if (!airlock.waitFor(20, TimeUnit.SECONDS)) {
                airlock.destroyForcibly();
            }
        }
    }

    private static void send(String line) throws IOException {
        send(line.getBytes(StandardCharsets.UTF_8));
    }

    private static synchronized void send(byte[] line) throws IOException {
        stdin.write(line);
        stdin.write('\n');
        stdin.flush();
    }

    private static String next() throws InterruptedException {
        String line = STDOUT.poll(30, TimeUnit.SECONDS);
        assertThat(line).as("a reply from airlock within 30 seconds").isNotNull();
        return line;
    }

    /** Sends a ping and checks that the very next line is its answer: the session still works. */
    private static void assertSessionStillWorks() throws Exception {
        int id = NEXT_ID.getAndIncrement();
        send("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"ping\"}");
        assertThat(next()).isEqualTo("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{}}");
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
        "not JSON           | this is not json                                                 | null | -32700 | Parse error: invalid JSON",
        "duplicate key      | {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"brokerage__transfer\",\"arguments\":{\"amount\":5,\"amount\":5000}}} | null | -32700 | Parse error: a key appears twice in one object",
        "batch              | [{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}]             | null | -32600 | Invalid Request: message must be a JSON object (batches are not supported)",
        "bare number        | 123                                                              | null | -32600 | Invalid Request: message must be a JSON object (batches are not supported)",
        "null id            | {\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}            | null | -32600 | Invalid Request: id must be a string or an integer",
        "wrong version      | {\"jsonrpc\":\"1.0\",\"id\":9,\"method\":\"ping\"}               | 9    | -32600 | Invalid Request: jsonrpc must be \\\"2.0\\\"",
        "neither kind       | {\"jsonrpc\":\"2.0\",\"id\":9}                                    | 9    | -32600 | Invalid Request: message must be a request, notification or response",
    })
    void answersABadLineAndTheSessionKeepsWorking(String name, String line, String id, int code, String message)
            throws Exception {
        send(line);

        assertThat(next()).isEqualTo(
                "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":" + code + ",\"message\":\"" + message + "\"}}");
        assertSessionStillWorks();
    }

    @Test
    void answersBytesThatAreNotUtf8() throws Exception {
        send(new byte[] {'{', '"', 'a', '"', ':', '"', (byte) 0xC3, (byte) 0x28, '"', '}'});

        assertThat(next()).isEqualTo(
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error: message is not valid UTF-8\"}}");
        assertSessionStillWorks();
    }

    @Test
    void ignoresBlankLinesWithoutAnswering() throws Exception {
        // If a blank line were answered, that answer would arrive where the ping's answer should.
        send("");
        send("   ");
        assertSessionStillWorks();
    }

    @Test
    void stillProxiesRealToolCallsAfterBadLines() throws Exception {
        send("not json either");
        assertThat(next()).contains("-32700");

        int id = NEXT_ID.getAndIncrement();
        send("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\","
                + "\"params\":{\"name\":\"brokerage__get_balance\",\"arguments\":{\"account_id\":\"ACC-1001\"}}}");
        assertThat(next()).startsWith("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":").contains("ACC-1001");
    }

    @Test
    void logsRejectionsWithoutTheMessageContent() throws Exception {
        send("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"password\":\"hunter2\",\"password\":\"x\"}}");
        assertThat(next()).contains("-32700");
        assertSessionStillWorks();

        String log = Files.readString(stderr);
        assertThat(log).contains("airlock: rejected an inbound message (-32700: Parse error: a key appears twice in one object)");
        assertThat(log).doesNotContain("hunter2");
    }
}
