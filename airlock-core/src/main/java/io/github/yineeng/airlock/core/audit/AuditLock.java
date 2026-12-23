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
 * <p>The operating system's lock is not fair: a process that releases it and asks again at once
 * would nearly always win against a process that is waiting for it, and could keep it waiting until
 * its timeout. So a process that has just released the lock waits {@value #GAP_MILLIS} ms before
 * taking it again, and a waiting process tries every {@value #RETRY_MILLIS} ms, so it gets its turn.
 *
 * <p>The operating system releases a process's file locks when it dies, however it dies, so a
 * killed writer never leaves the log locked.
 */
final class AuditLock {

    /** How often to try again while another process holds the lock. */
    private static final long RETRY_MILLIS = 1;

    /** How long this process leaves the lock free after releasing it, so a waiting process can take it. */
    private static final long GAP_MILLIS = 2;

    /** This JVM's side of one lock file: a queue for its threads, and when it last released the lock. */
    private static final class Turn {
        final ReentrantLock queue = new ReentrantLock(true);
        volatile long releasedAt = System.nanoTime() - TimeUnit.MILLISECONDS.toNanos(GAP_MILLIS);
    }

    private static final Map<Path, Turn> IN_THIS_JVM = new ConcurrentHashMap<>();

    private AuditLock() {
    }

    /** A held lock. Closing it releases the operating system's lock and then this JVM's. */
    static final class Held implements AutoCloseable {
        private final Turn turn;
        private final FileChannel channel;

        private Held(Turn turn, FileChannel channel) {
            this.turn = turn;
            this.channel = channel;
        }

        @Override
        public void close() throws IOException {
            try {
                // Closing the channel releases its lock.
                channel.close();
            } finally {
                turn.releasedAt = System.nanoTime();
                turn.queue.unlock();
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
        Turn turn = IN_THIS_JVM.computeIfAbsent(lockFile.toAbsolutePath().normalize(), path -> new Turn());
        ReentrantLock jvm = turn.queue;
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
            long gapLeft = turn.releasedAt + TimeUnit.MILLISECONDS.toNanos(GAP_MILLIS) - System.nanoTime();
            if (gapLeft > 0) {
                TimeUnit.NANOSECONDS.sleep(gapLeft);
            }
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
                    return new Held(turn, channel);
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
