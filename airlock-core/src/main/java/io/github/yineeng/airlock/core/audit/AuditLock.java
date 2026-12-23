package io.github.yineeng.airlock.core.audit;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The lock every writer of one audit log holds while it adds records, so records from several
 * threads and several airlock processes never mix and each one continues the chain from the true
 * end of the file.
 *
 * <p>The lock is taken on a file of its own ({@code audit.lock}), never on the log. Closing any
 * channel to a file can release all of this JVM's locks on that file, so a lock on the log itself
 * could be lost by merely reading it; and on Windows a lock on the log would stop {@code verify}
 * from reading it. Inside one JVM, threads queue on a {@link ReentrantLock} first, because the
 * operating system's lock belongs to the whole process and cannot tell two threads apart.
 *
 * <p>The operating system releases a process's file locks when it dies, however it dies, so a
 * killed writer never leaves the log locked.
 */
final class AuditLock {

    /** How often to try again while another process holds the lock. */
    private static final long RETRY_MILLIS = 5;

    /** One queue per lock file, for the threads of this JVM. */
    private static final Map<Path, ReentrantLock> IN_THIS_JVM = new ConcurrentHashMap<>();

    private AuditLock() {
    }

    /** A held lock. Closing it releases the operating system's lock and then this JVM's. */
    static final class Held implements AutoCloseable {
        private final ReentrantLock jvm;
        private final FileChannel channel;

        private Held(ReentrantLock jvm, FileChannel channel) {
            this.jvm = jvm;
            this.channel = channel;
        }

        @Override
        public void close() throws IOException {
            try {
                // Closing the channel releases its lock.
                channel.close();
            } finally {
                jvm.unlock();
            }
        }
    }

    /**
     * Takes the lock, waiting at most {@code timeout} in all.
     *
     * @throws AuditWriteException of kind {@link AuditWriteException.Kind#NOT_WRITTEN} if the lock
     *     stayed busy for the whole time, or the thread was interrupted while waiting
     * @throws IOException if the lock file cannot be opened or locked
     */
    static Held acquire(Path lockFile, Duration timeout) throws AuditWriteException, IOException {
        long deadline = System.nanoTime() + timeout.toNanos();
        ReentrantLock jvm = IN_THIS_JVM.computeIfAbsent(lockFile.toAbsolutePath().normalize(),
                path -> new ReentrantLock(true));
        try {
            if (!jvm.tryLock(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                throw busy(lockFile, timeout);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw AuditWriteException.notWritten("interrupted while waiting for the audit log's lock");
        }
        FileChannel channel = null;
        boolean held = false;
        try {
            channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            while (true) {
                FileLock lock;
                try {
                    lock = channel.tryLock();
                } catch (OverlappingFileLockException e) {
                    // This JVM holds it through another path to the same file: wait as for another process.
                    lock = null;
                }
                if (lock != null) {
                    held = true;
                    return new Held(jvm, channel);
                }
                if (System.nanoTime() >= deadline) {
                    throw busy(lockFile, timeout);
                }
                Thread.sleep(RETRY_MILLIS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw AuditWriteException.notWritten("interrupted while waiting for the audit log's lock");
        } finally {
            if (!held) {
                try {
                    if (channel != null) {
                        channel.close();
                    }
                } finally {
                    jvm.unlock();
                }
            }
        }
    }

    private static AuditWriteException busy(Path lockFile, Duration timeout) {
        return AuditWriteException.notWritten("the audit log's lock (" + lockFile + ") stayed busy for "
                + timeout.toMillis() + " ms, so nothing was written");
    }
}
