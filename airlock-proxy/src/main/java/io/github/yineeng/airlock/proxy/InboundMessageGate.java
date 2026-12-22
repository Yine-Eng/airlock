package io.github.yineeng.airlock.proxy;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Sits between stdin and the MCP SDK and passes on only messages that are safe for it.
 *
 * <p>stdin carries one JSON-RPC message per line. For each line:
 * <ul>
 *   <li>a blank line is skipped silently;</li>
 *   <li>a line longer than the size limit is discarded up to its newline and answered with an
 *       error;</li>
 *   <li>a line {@link JsonRpcEnvelope} rejects is answered with a JSON-RPC error and not passed
 *       on;</li>
 *   <li>any other line is passed on byte for byte, unchanged.</li>
 * </ul>
 * The session stays open in every case. The SDK reads from this stream as from stdin; error
 * replies go to stdout through the shared {@link LineAtomicOutputStream}.
 *
 * <p>Rejections are logged without the message's content, which may hold secrets.
 */
final class InboundMessageGate extends InputStream {

    /** The largest message accepted, in bytes. */
    static final int DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024;

    private final InputStream in;
    private final LineAtomicOutputStream replies;
    private final int maxMessageBytes;
    private final Consumer<String> log;

    /** The accepted line being handed to the reader, including its newline. */
    private byte[] current = new byte[0];
    private int position;

    InboundMessageGate(InputStream in, LineAtomicOutputStream replies, int maxMessageBytes, Consumer<String> log) {
        this.in = new BufferedInputStream(Objects.requireNonNull(in, "in"));
        this.replies = Objects.requireNonNull(replies, "replies");
        if (maxMessageBytes < 1) {
            throw new IllegalArgumentException("maxMessageBytes must be positive");
        }
        this.maxMessageBytes = maxMessageBytes;
        this.log = Objects.requireNonNull(log, "log");
    }

    @Override
    public int read() throws IOException {
        if (!fill()) {
            return -1;
        }
        return current[position++] & 0xFF;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        Objects.checkFromIndexSize(off, len, b.length);
        if (len == 0) {
            return 0;
        }
        if (!fill()) {
            return -1;
        }
        int n = Math.min(len, current.length - position);
        System.arraycopy(current, position, b, off, n);
        position += n;
        return n;
    }

    @Override
    public void close() throws IOException {
        in.close();
    }

    /** Makes sure there are bytes to hand out. Returns false at the end of input. */
    private boolean fill() throws IOException {
        while (position >= current.length) {
            RawLine line = readRawLine();
            if (line == null) {
                return false;
            }
            if (line.tooLarge()) {
                reject(JsonRpcEnvelope.tooLarge(maxMessageBytes));
                continue;
            }
            if (isBlank(line.bytes())) {
                continue;
            }
            Optional<JsonRpcEnvelope.Rejection> rejection = JsonRpcEnvelope.check(line.bytes());
            if (rejection.isPresent()) {
                reject(rejection.get());
                continue;
            }
            current = Arrays.copyOf(line.bytes(), line.bytes().length + 1);
            current[current.length - 1] = '\n';
            position = 0;
        }
        return true;
    }

    private void reject(JsonRpcEnvelope.Rejection rejection) throws IOException {
        replies.writeLine(JsonRpcEnvelope.errorReply(rejection));
        log.accept("rejected an inbound message (" + rejection.code() + ": " + rejection.message() + ")");
    }

    /** One line without its newline. */
    private record RawLine(byte[] bytes, boolean tooLarge) {
    }

    /**
     * Reads up to the next newline. Bytes past the size limit are read and thrown away, so the
     * next line starts in the right place. Returns null at the end of input.
     */
    private RawLine readRawLine() throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        boolean tooLarge = false;
        boolean sawAnything = false;
        int b;
        while ((b = in.read()) != -1) {
            sawAnything = true;
            if (b == '\n') {
                return new RawLine(buffer.toByteArray(), tooLarge);
            }
            if (buffer.size() < maxMessageBytes) {
                buffer.write(b);
            } else {
                tooLarge = true;
            }
        }
        // End of input: a final line without a newline still counts.
        return sawAnything ? new RawLine(buffer.toByteArray(), tooLarge) : null;
    }

    private static boolean isBlank(byte[] line) {
        for (byte b : line) {
            if (b != ' ' && b != '\t' && b != '\r') {
                return false;
            }
        }
        return true;
    }
}
