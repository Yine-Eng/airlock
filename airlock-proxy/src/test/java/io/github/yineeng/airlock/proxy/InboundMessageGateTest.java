package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class InboundMessageGateTest {

    private static final String PING_1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
    private static final String PING_2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";

    private final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
    private final List<String> log = new ArrayList<>();

    private InboundMessageGate gate(byte[] stdin, int maxMessageBytes) {
        return new InboundMessageGate(new ByteArrayInputStream(stdin), new LineAtomicOutputStream(stdout),
                maxMessageBytes, log::add);
    }

    /** Everything the SDK would read through the gate. */
    private String passedOn(String stdin) throws IOException {
        return passedOn(stdin.getBytes(StandardCharsets.UTF_8), InboundMessageGate.DEFAULT_MAX_MESSAGE_BYTES);
    }

    private String passedOn(byte[] stdin, int maxMessageBytes) throws IOException {
        try (InboundMessageGate gate = gate(stdin, maxMessageBytes)) {
            return new String(gate.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** The error replies airlock wrote to stdout. */
    private List<String> replies() {
        String written = stdout.toString(StandardCharsets.UTF_8);
        return written.isEmpty() ? List.of() : List.of(written.split("\n"));
    }

    @Test
    void passesGoodMessagesOnByteForByte() throws IOException {
        String unicode = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{\"memo\":\"café ✓\"}}";
        String crlf = PING_2 + "\r";

        assertThat(passedOn(PING_1 + "\n" + unicode + "\n" + crlf + "\n"))
                .isEqualTo(PING_1 + "\n" + unicode + "\n" + crlf + "\n");
        assertThat(replies()).isEmpty();
        assertThat(log).isEmpty();
    }

    @Test
    void skipsBlankLinesSilently() throws IOException {
        // One blank line is enough to end the SDK's session, so it must never reach the SDK.
        assertThat(passedOn("\n" + PING_1 + "\n   \n\t\r\n\n" + PING_2 + "\n"))
                .isEqualTo(PING_1 + "\n" + PING_2 + "\n");
        assertThat(replies()).isEmpty();
    }

    @Test
    void answersABadLineAndKeepsGoing() throws IOException {
        assertThat(passedOn(PING_1 + "\nnot json\n" + PING_2 + "\n")).isEqualTo(PING_1 + "\n" + PING_2 + "\n");

        assertThat(replies()).containsExactly(
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error: invalid JSON\"}}");
        assertThat(log).containsExactly("rejected an inbound message (-32700: Parse error: invalid JSON)");
    }

    @Test
    void answersEveryBadLineInARow() throws IOException {
        assertThat(passedOn("[]\n{}\n\"x\"\n" + PING_1 + "\n")).isEqualTo(PING_1 + "\n");

        assertThat(replies()).hasSize(3);
    }

    @Test
    void answersWithTheRequestIdWhenItCanBeRead() throws IOException {
        passedOn("{\"jsonrpc\":\"1.0\",\"id\":7,\"method\":\"ping\"}\n");

        assertThat(replies()).singleElement().asString().startsWith("{\"jsonrpc\":\"2.0\",\"id\":7,");
    }

    @Test
    void discardsAnOversizedLineToItsEndWithoutReadingTheRestAsAMessage() throws IOException {
        // The part past the limit is itself a valid message. It must be thrown away with the rest
        // of the line, never passed on as if it were the next message.
        String smuggled = "{\"jsonrpc\":\"2.0\",\"id\":666,\"method\":\"ping\"}";
        String oversized = "x".repeat(100) + smuggled;
        byte[] stdin = (oversized + "\n" + PING_1 + "\n").getBytes(StandardCharsets.UTF_8);

        assertThat(passedOn(stdin, 64)).isEqualTo(PING_1 + "\n");
        assertThat(replies()).containsExactly(
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,"
                        + "\"message\":\"Invalid Request: message is larger than 64 bytes\"}}");
    }

    @Test
    void acceptsALineExactlyAtTheLimitButNotOneByteMore() throws IOException {
        int size = PING_1.getBytes(StandardCharsets.UTF_8).length;

        assertThat(passedOn((PING_1 + "\n").getBytes(StandardCharsets.UTF_8), size)).isEqualTo(PING_1 + "\n");
        assertThat(passedOn((PING_1 + "\n").getBytes(StandardCharsets.UTF_8), size - 1)).isEmpty();
        assertThat(replies()).singleElement().asString().contains("larger than " + (size - 1) + " bytes");
    }

    @Test
    void checksAFinalLineThatHasNoNewline() throws IOException {
        assertThat(passedOn(PING_1 + "\n" + PING_2)).isEqualTo(PING_1 + "\n" + PING_2 + "\n");
        assertThat(passedOn(PING_1 + "\nnot json")).isEqualTo(PING_1 + "\n");
        assertThat(replies()).hasSize(1);
    }

    @Test
    void reportsTheEndOfInputAndKeepsReportingIt() throws IOException {
        try (InboundMessageGate gate = gate(new byte[0], 1024)) {
            assertThat(gate.read()).isEqualTo(-1);
            assertThat(gate.read(new byte[8], 0, 8)).isEqualTo(-1);
            assertThat(gate.read()).isEqualTo(-1);
        }
    }

    @Test
    void readingOneByteAtATimeGivesTheSameResult() throws IOException {
        String stdin = PING_1 + "\nnot json\n\n" + PING_2 + "\n";
        ByteArrayOutputStream oneByOne = new ByteArrayOutputStream();
        try (InboundMessageGate gate = gate(stdin.getBytes(StandardCharsets.UTF_8), 1024)) {
            int b;
            while ((b = gate.read()) != -1) {
                oneByOne.write(b);
            }
        }

        assertThat(oneByOne.toString(StandardCharsets.UTF_8)).isEqualTo(PING_1 + "\n" + PING_2 + "\n");
    }

    @Test
    void aZeroLengthReadReadsNothing() throws IOException {
        try (InboundMessageGate gate = gate((PING_1 + "\n").getBytes(StandardCharsets.UTF_8), 1024)) {
            assertThat(gate.read(new byte[4], 0, 0)).isZero();
            assertThat(new String(gate.readAllBytes(), StandardCharsets.UTF_8)).isEqualTo(PING_1 + "\n");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"password\":\"hunter2\"",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"login\",\"params\":{\"pw\":\"hunter2\",\"pw\":\"hunter2\"}}",
        "hunter2 hunter2",
    })
    void neverLogsOrRepliesWithTheContentOfARejectedMessage(String bad) throws IOException {
        passedOn(bad + "\n");

        assertThat(log).singleElement().asString().doesNotContain("hunter2");
        assertThat(replies()).singleElement().asString().doesNotContain("hunter2");
    }
}
