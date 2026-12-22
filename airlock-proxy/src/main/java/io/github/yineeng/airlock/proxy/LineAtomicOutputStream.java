package io.github.yineeng.airlock.proxy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Objects;

/**
 * An output stream that only ever writes whole lines, so two writers sharing stdout cannot mix
 * their messages.
 *
 * <p>stdout carries newline-delimited JSON-RPC. The MCP SDK writes its replies here from one
 * thread, and {@link InboundMessageGate} writes error replies from another. Bytes written through
 * the stream are held until their line is complete, and each complete line goes out in one
 * piece. {@link #writeLine} writes a whole line directly. Either way, a line is never interrupted
 * by part of another.
 */
final class LineAtomicOutputStream extends OutputStream {

    private final OutputStream out;
    private final ByteArrayOutputStream pending = new ByteArrayOutputStream();

    LineAtomicOutputStream(OutputStream out) {
        this.out = Objects.requireNonNull(out, "out");
    }

    @Override
    public synchronized void write(int b) throws IOException {
        pending.write(b);
        if (b == '\n') {
            pending.writeTo(out);
            pending.reset();
        }
    }

    @Override
    public synchronized void write(byte[] b, int off, int len) throws IOException {
        Objects.checkFromIndexSize(off, len, b.length);
        int start = off;
        int end = off + len;
        for (int i = off; i < end; i++) {
            if (b[i] == '\n') {
                pending.write(b, start, i + 1 - start);
                pending.writeTo(out);
                pending.reset();
                start = i + 1;
            }
        }
        pending.write(b, start, end - start);
    }

    /** Writes one complete line, adding the newline, and flushes it. */
    synchronized void writeLine(byte[] line) throws IOException {
        out.write(line);
        out.write('\n');
        out.flush();
    }

    /** Flushes the lines already written. An unfinished line stays held until it is complete. */
    @Override
    public synchronized void flush() throws IOException {
        out.flush();
    }

    @Override
    public synchronized void close() throws IOException {
        pending.writeTo(out);
        pending.reset();
        out.close();
    }
}
