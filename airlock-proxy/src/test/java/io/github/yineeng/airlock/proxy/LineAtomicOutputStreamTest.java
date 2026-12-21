package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class LineAtomicOutputStreamTest {

    private final ByteArrayOutputStream sink = new ByteArrayOutputStream();
    private final LineAtomicOutputStream out = new LineAtomicOutputStream(sink);

    private void write(String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.UTF_8));
    }

    private String written() {
        return sink.toString(StandardCharsets.UTF_8);
    }

    @Test
    void aWholeLineCanNeverLandInsideAnUnfinishedOne() throws IOException {
        // The SDK has written the first part of its reply when airlock writes an error reply.
        write("{\"id\":1,");
        out.writeLine("{\"error\":true}".getBytes(StandardCharsets.UTF_8));
        write("\"result\":{}}\n");

        assertThat(written()).isEqualTo("{\"error\":true}\n{\"id\":1,\"result\":{}}\n");
    }

    @Test
    void holdsAnUnfinishedLineEvenWhenFlushed() throws IOException {
        write("{\"id\":1,");
        out.flush();

        assertThat(written()).isEmpty();
    }

    @Test
    void writesEveryCompleteLineFromOneWriteAndHoldsTheRest() throws IOException {
        write("a\nb\nc");

        assertThat(written()).isEqualTo("a\nb\n");

        write("d\n");
        assertThat(written()).isEqualTo("a\nb\ncd\n");
    }

    @Test
    void handlesSingleByteWrites() throws IOException {
        for (byte b : "x\ny".getBytes(StandardCharsets.UTF_8)) {
            out.write(b);
        }

        assertThat(written()).isEqualTo("x\n");
    }

    @Test
    void writesAnUnfinishedLineWhenClosed() throws IOException {
        write("last");
        out.close();

        assertThat(written()).isEqualTo("last");
    }

    @Test
    void writeLineFlushes() throws IOException {
        int[] flushes = {0};
        LineAtomicOutputStream counted = new LineAtomicOutputStream(new ByteArrayOutputStream() {
            @Override
            public void flush() {
                flushes[0]++;
            }
        });

        counted.writeLine("x".getBytes(StandardCharsets.UTF_8));

        assertThat(flushes[0]).isEqualTo(1);
    }

    @Test
    void checksArrayBounds() {
        assertThatThrownBy(() -> out.write(new byte[4], 3, 2)).isInstanceOf(IndexOutOfBoundsException.class);
    }

    @Test
    void twoWritersAtOnceNeverMixTheirLines() throws Exception {
        // One thread writes replies in three pieces, as a writer that buffers per field might.
        // Another writes whole error lines. Every line that comes out must be one or the other.
        int rounds = 2_000;
        String reply = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
        String error = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}";
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Future<?> replies = pool.submit(() -> {
                start.await();
                for (int i = 0; i < rounds; i++) {
                    write(reply.substring(0, 10));
                    write(reply.substring(10));
                    write("\n");
                }
                return null;
            });
            Future<?> errors = pool.submit(() -> {
                start.await();
                for (int i = 0; i < rounds; i++) {
                    out.writeLine(error.getBytes(StandardCharsets.UTF_8));
                }
                return null;
            });
            start.countDown();
            replies.get(30, TimeUnit.SECONDS);
            errors.get(30, TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }

        List<String> lines = Arrays.asList(written().split("\n", -1));
        assertThat(lines.get(lines.size() - 1)).isEmpty(); // the output ends with a newline
        List<String> complete = lines.subList(0, lines.size() - 1);
        assertThat(complete).hasSize(2 * rounds).containsOnly(reply, error);
        assertThat(complete).filteredOn(reply::equals).hasSize(rounds);
    }
}
