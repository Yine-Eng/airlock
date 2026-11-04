package io.github.yineeng.airlock.proxy;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.CountDownLatch;

/**
 * Counts down a latch the first time the wrapped stream reports end-of-file or fails. Used on
 * stdin so the proxy shuts down (and stops its upstreams) as soon as its client goes away.
 */
public final class EofSignalingInputStream extends FilterInputStream {

    private final CountDownLatch eof;

    public EofSignalingInputStream(InputStream in, CountDownLatch eof) {
        super(in);
        this.eof = eof;
    }

    @Override
    public int read() throws IOException {
        return signalIfEof(guard(super::read));
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        return signalIfEof(guard(() -> super.read(b, off, len)));
    }

    private int signalIfEof(int n) {
        if (n < 0) {
            eof.countDown();
        }
        return n;
    }

    private int guard(IoRead read) throws IOException {
        try {
            return read.get();
        } catch (IOException e) {
            eof.countDown();
            throw e;
        }
    }

    @FunctionalInterface
    private interface IoRead {
        int get() throws IOException;
    }
}
