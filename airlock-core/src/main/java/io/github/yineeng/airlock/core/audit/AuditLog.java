package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.io.Folders;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Adds records to an audit log: the file {@value #FILE_NAME} in an audit folder, which several
 * airlock processes may share.
 *
 * <p>All file and lock work happens on one writer thread of this log's own, which nothing else
 * interrupts. A caller hands its record over and waits, and an interrupt does not stop the wait: a
 * {@code FileChannel} closes when its thread is interrupted, which would lose the record or break
 * the log, and a cancelled call's "unknown" result is exactly the kind of record that must not be
 * lost. The caller's interrupt is set again once its record is done.
 *
 * <p>Each record has {@link #LOCK_TIMEOUT} from the moment it is handed over, time spent waiting
 * behind other records included. A record whose time runs out before the writer thread reaches it
 * is taken out of the queue and never written.
 *
 * <p>The writer thread adds each record under the lock in {@value #LOCK_NAME} ({@link AuditLock}),
 * in this order:
 * <ol>
 *   <li>Check that the last record this airlock wrote is still at its place, byte for byte. If the
 *       file was cut, replaced, deleted or rewritten, the log is broken: nothing more is written to
 *       it, and a deleted file is never created again while airlock runs.
 *   <li>Read the end of the file ({@link LogTail}), which another process may have just added to:
 *       the next record continues from the last complete line there. If that line is not a valid
 *       record, the log is broken.
 *   <li>If the file ends in a half-written line, which a writer that died mid-write leaves behind,
 *       end it with a line break and seal it with a {@code torn} record naming its bytes. It is never
 *       cut away, since it is evidence.
 *   <li>Write the record and its line break in one write, and force them to disk before returning.
 *       A decision record is therefore on disk before its call can be forwarded. When a new log is
 *       begun, its folder is forced too, so that the new file itself survives a power cut. Java
 *       cannot force a folder on Windows, so there the step is skipped: every record in the file is
 *       still forced, and the only risk is losing a brand-new log file in a power cut right after it
 *       was created, in which case the next start says "new audit log" again.
 * </ol>
 *
 * <p>If that write fails part way, as on a full disk, the file is cut back to its size before the
 * write, still under the lock, and forced. Only bytes this airlock has just written and never
 * reported as written are removed; a half-written line that was there before is kept. If the cut is
 * confirmed, nothing was written and the log can go on once there is space. If not, the log is broken.
 *
 * <p>Hashes are always taken from the bytes on disk, never from text decoded from them. Times come
 * from the clock as they are and may go backwards; {@code seq} gives the order.
 *
 * <p>A failure of kind {@link AuditWriteException.Kind#BROKEN} is final: every later record is
 * refused, until a new airlock opens the log again and checks it afresh. A failure of kind
 * {@link AuditWriteException.Kind#NOT_WRITTEN} changes nothing, and the next record may succeed.
 */
public final class AuditLog {

    /** The log's file name in the audit folder. */
    public static final String FILE_NAME = "audit.jsonl";

    /** The lock file's name in the audit folder. */
    public static final String LOCK_NAME = "audit.lock";

    /** How long a record may wait, for the records before it and for the lock, before it is refused. */
    public static final Duration LOCK_TIMEOUT = Duration.ofSeconds(5);

    /** The file operations the writer uses. Tests replace them to fail as a full or broken disk would. */
    interface Disk {
        /** Writes all the bytes at the position. */
        void write(FileChannel channel, ByteBuffer bytes, long position) throws IOException;

        default void truncate(FileChannel channel, long size) throws IOException {
            channel.truncate(size);
        }

        default void force(FileChannel channel) throws IOException {
            channel.force(true);
        }

        /** Opens a folder so that its list of files can be forced to disk. */
        default FileChannel openFolder(Path folder) throws IOException {
            return FileChannel.open(folder, StandardOpenOption.READ);
        }

        /** Whether this is Windows, where Java cannot open a folder to force it. */
        default boolean windows() {
            return WINDOWS;
        }
    }

    private static final boolean WINDOWS = System.getProperty("os.name", "").startsWith("Windows");

    static final Disk DIRECT = (channel, bytes, position) -> {
        while (bytes.hasRemaining()) {
            position += channel.write(bytes, position);
        }
    };

    /** The last record this airlock wrote: where it starts, and its bytes with the line break. */
    private record Written(long seq, long offset, byte[] bytes) {
    }

    private final Path folder;
    private final Path file;
    private final Path lockFile;
    private final String instance;
    private final Consumer<String> notices;
    private final Clock clock;
    private final Duration lockTimeout;
    private final Disk disk;
    private final ExecutorService writer;
    private final AtomicBoolean stopped = new AtomicBoolean();
    private AuditRecord startRecord;

    // Used only on the writer thread.
    private Written mine;
    private AuditWriteException broken;
    private boolean stopWritten;

    private AuditLog(Path folder, String instance, Consumer<String> notices, Clock clock, Duration lockTimeout,
            Disk disk) {
        this.folder = folder;
        this.file = folder.resolve(FILE_NAME);
        this.lockFile = folder.resolve(LOCK_NAME);
        this.instance = AuditChecks.ref(instance, "instance");
        this.notices = Objects.requireNonNull(notices, "notices");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.lockTimeout = Objects.requireNonNull(lockTimeout, "lockTimeout");
        this.disk = Objects.requireNonNull(disk, "disk");
        this.writer = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "airlock-audit-writer");
            // A log that was never stopped, such as a broken one, must not keep the process alive.
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * Opens the log in the given folder, creating the folder and the file if needed, and writes the
     * start record. airlock must not serve if this fails.
     *
     * @param instance this airlock process's id, written in each of its records
     * @param start what airlock started with
     * @param notices receives one-line messages worth showing: a new log was begun, or a
     *     half-written line was sealed
     * @throws AuditWriteException if the start record could not be written
     */
    public static AuditLog open(Path folder, String instance, Start start, Consumer<String> notices)
            throws AuditWriteException {
        return open(folder, instance, start, notices, Clock.systemUTC(), LOCK_TIMEOUT, DIRECT);
    }

    static AuditLog open(Path folder, String instance, Start start, Consumer<String> notices, Clock clock,
            Duration lockTimeout, Disk disk) throws AuditWriteException {
        Objects.requireNonNull(start, "start");
        try {
            Folders.create(folder);
        } catch (IOException e) {
            throw AuditWriteException.broken("could not create the audit folder " + folder + ": " + describe(e), e);
        }
        AuditLog log = new AuditLog(folder, instance, notices, clock, lockTimeout, disk);
        try {
            log.startRecord = log.submit(start, true);
        } catch (AuditWriteException | RuntimeException e) {
            log.writer.shutdown();
            throw e;
        }
        return log;
    }

    /** The start record this airlock wrote when it opened the log. */
    public AuditRecord startRecord() {
        return startRecord;
    }

    /** The log file. */
    public Path file() {
        return file;
    }

    /**
     * Adds a decision or result record and returns it as written. An interrupt does not stop this;
     * the thread's interrupt is set again afterwards.
     *
     * @throws AuditWriteException if it was not written; see {@link AuditWriteException#kind()}
     * @throws IllegalStateException if the log was stopped
     */
    public AuditRecord append(AuditEvent event) throws AuditWriteException {
        if (!(event instanceof CallDecision || event instanceof CallResult)) {
            throw new IllegalArgumentException("only decision and result records are added this way, not "
                    + event.type());
        }
        if (stopped.get()) {
            throw new IllegalStateException("the audit log was stopped");
        }
        return submit(event, false);
    }

    /**
     * Adds the stop record, after which nothing more can be added, and ends the writer thread.
     *
     * @throws AuditWriteException if it was not written
     */
    public AuditRecord stop() throws AuditWriteException {
        if (!stopped.compareAndSet(false, true)) {
            throw new IllegalStateException("the audit log was stopped");
        }
        try {
            return submit(new Stop(), false);
        } finally {
            writer.shutdown();
        }
    }

    /** Hands a record to the writer thread and waits for it, at most until its time runs out in the queue. */
    private AuditRecord submit(AuditEvent event, boolean opening) throws AuditWriteException {
        Request request = new Request(event, opening, System.nanoTime() + lockTimeout.toNanos());
        try {
            writer.execute(() -> run(request));
        } catch (RejectedExecutionException e) {
            throw new IllegalStateException("the audit log was stopped");
        }
        return request.await();
    }

    /** One record handed to the writer thread. */
    private final class Request {
        private static final int QUEUED = 0;
        private static final int RUNNING = 1;
        private static final int TAKEN_OUT = 2;

        final AuditEvent event;
        final boolean opening;
        final long deadline;
        final AtomicInteger state = new AtomicInteger(QUEUED);
        final CompletableFuture<AuditRecord> done = new CompletableFuture<>();

        Request(AuditEvent event, boolean opening, long deadline) {
            this.event = event;
            this.opening = opening;
            this.deadline = deadline;
        }

        /**
         * Waits for the record, ignoring interrupts until it is done. A record still queued when its
         * time runs out is taken out of the queue. One the writer thread has begun is waited for to
         * the end, since it may already be on disk; the writer stops waiting for the lock at the same
         * time limit.
         */
        AuditRecord await() throws AuditWriteException {
            boolean interrupted = false;
            try {
                while (true) {
                    try {
                        if (state.get() != QUEUED) {
                            return done.get();
                        }
                        long left = deadline - System.nanoTime();
                        if (left <= 0) {
                            if (state.compareAndSet(QUEUED, TAKEN_OUT)) {
                                throw busy();
                            }
                            continue;
                        }
                        return done.get(left, TimeUnit.NANOSECONDS);
                    } catch (InterruptedException e) {
                        interrupted = true;
                    } catch (TimeoutException e) {
                        // Look again: still queued, or begun meanwhile.
                    } catch (ExecutionException e) {
                        throw rethrow(e.getCause());
                    }
                }
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private static AuditWriteException rethrow(Throwable cause) {
        if (cause instanceof AuditWriteException e) {
            return e;
        }
        if (cause instanceof RuntimeException e) {
            throw e;
        }
        if (cause instanceof Error e) {
            throw e;
        }
        throw new IllegalStateException(cause);
    }

    private AuditWriteException busy() {
        return AuditWriteException.notWritten("the audit log stayed busy for " + lockTimeout.toMillis()
                + " ms (its lock is " + lockFile + "), so nothing was written");
    }

    /** On the writer thread: writes a record unless it was taken out of the queue. */
    private void run(Request request) {
        if (!request.state.compareAndSet(Request.QUEUED, Request.RUNNING)) {
            return;
        }
        try {
            if (stopWritten) {
                throw new IllegalStateException("the audit log was stopped");
            }
            AuditRecord record = write(request);
            if (request.event instanceof Stop) {
                stopWritten = true;
            }
            request.done.complete(record);
        } catch (Throwable e) {
            request.done.completeExceptionally(e);
        }
    }

    private AuditRecord write(Request request) throws AuditWriteException {
        if (broken != null) {
            throw AuditWriteException.broken("the audit log stopped taking records earlier: " + broken.getMessage());
        }
        long left = request.deadline - System.nanoTime();
        try (AuditLock.Held lock = left <= 0 ? null : AuditLock.acquire(lockFile, Duration.ofNanos(left))) {
            if (lock == null) {
                throw busy();
            }
            return writeLocked(request.event, request.opening);
        } catch (AuditWriteException e) {
            if (e.kind() == AuditWriteException.Kind.BROKEN) {
                broken = e;
            }
            throw e;
        } catch (IOException e) {
            broken = AuditWriteException.broken("could not write to the audit log " + file + ": " + describe(e), e);
            throw broken;
        }
    }

    private AuditRecord writeLocked(AuditEvent event, boolean opening) throws AuditWriteException, IOException {
        OpenOption[] options = opening
                ? new OpenOption[] {StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.CREATE}
                : new OpenOption[] {StandardOpenOption.READ, StandardOpenOption.WRITE};
        FileChannel channel;
        try {
            channel = FileChannel.open(file, options);
        } catch (NoSuchFileException e) {
            throw AuditWriteException.broken("the audit log " + file + " is gone: it was deleted or moved after"
                    + " this airlock wrote to it, and airlock does not begin a new log while it runs");
        }
        try (channel) {
            long size = channel.size();
            if (mine != null) {
                checkMine(channel, size);
            }
            LogTail tail = LogTail.read(channel, size, file);
            Instant now = clock.instant();

            ByteArrayOutputStream batch = new ByteArrayOutputStream();
            long seq = tail.nextSeq();
            String prev = tail.prev();
            if (tail.torn()) {
                byte[] torn = new AuditRecord(seq++, prev, now, instance,
                        new Torn(tail.fragmentOffset(), tail.fragmentLength(), tail.fragmentSha256())).bytes();
                batch.write('\n');
                batch.writeBytes(torn);
                batch.write('\n');
                prev = Sha256.hex(torn);
            }
            AuditRecord record = new AuditRecord(seq, prev, now, instance, event);
            byte[] bytes = record.bytes();
            if (bytes.length > AuditRecord.MAX_LINE_BYTES) {
                throw AuditWriteException.notWritten("the " + event.type() + " record is " + bytes.length
                        + " bytes, more than the " + AuditRecord.MAX_LINE_BYTES + " a record may have");
            }
            long offset = size + batch.size();
            batch.writeBytes(bytes);
            batch.write('\n');

            try {
                disk.write(channel, ByteBuffer.wrap(batch.toByteArray()), size);
            } catch (IOException e) {
                throw undo(channel, size, e);
            }
            boolean newLog = opening && tail.nextSeq() == 1;
            try {
                disk.force(channel);
                if (newLog) {
                    forceFolder();
                }
            } catch (IOException e) {
                throw AuditWriteException.broken("could not force the audit log " + file + " to disk: "
                        + describe(e), e);
            }
            byte[] line = Arrays.copyOf(bytes, bytes.length + 1);
            line[bytes.length] = '\n';
            mine = new Written(seq, offset, line);

            if (newLog) {
                notices.accept("new audit log at " + file + " (if there was one before, it was deleted or moved)");
            }
            if (tail.torn()) {
                notices.accept("sealed a half-written line at byte " + tail.fragmentOffset() + " of " + file + " ("
                        + tail.fragmentLength() + " bytes, left by a writer that stopped mid-write)");
            }
            return record;
        }
    }

    /**
     * Forces the folder's list of files to disk, so a new log file survives a power cut. Skipped on
     * Windows, where Java cannot do it. Elsewhere, a folder that cannot be opened is reported and
     * airlock goes on, since every record is still forced; a folder that cannot be forced breaks the
     * log, like any record that cannot be forced.
     */
    private void forceFolder() throws IOException {
        if (disk.windows()) {
            return;
        }
        FileChannel channel;
        try {
            channel = disk.openFolder(folder);
        } catch (IOException e) {
            notices.accept("could not open the audit folder " + folder + " to force it to disk (" + describe(e)
                    + "), so a brand-new log might not survive a power cut");
            return;
        }
        try (channel) {
            disk.force(channel);
        }
    }

    /**
     * After a write failed, perhaps part way: cuts the file back to its size before the write, which
     * removes only the bytes just written, and forces it. Nothing was written if that is confirmed.
     */
    private AuditWriteException undo(FileChannel channel, long size, IOException failure) {
        String what = "writing to the audit log " + file + " failed: " + describe(failure);
        try {
            disk.truncate(channel, size);
            disk.force(channel);
            if (channel.size() == size) {
                return AuditWriteException.notWritten(what + " (the part written was removed, so the log is as"
                        + " it was)", failure);
            }
        } catch (IOException e) {
            failure.addSuppressed(e);
        }
        return AuditWriteException.broken(what + ", and the part written could not be removed (the next airlock"
                + " to start seals it)", failure);
    }

    /** Fails unless the last record this airlock wrote is still where it wrote it, byte for byte. */
    private void checkMine(FileChannel channel, long size) throws AuditWriteException, IOException {
        long end = mine.offset() + mine.bytes().length;
        if (size < end) {
            throw AuditWriteException.broken("the audit log " + file + " is shorter than when this airlock last"
                    + " wrote to it (" + size + " bytes, but record " + mine.seq() + " ended at byte " + end
                    + "): it was cut or replaced");
        }
        byte[] there = new byte[mine.bytes().length];
        LogTail.readFully(channel, ByteBuffer.wrap(there), mine.offset());
        if (!Arrays.equals(there, mine.bytes())) {
            throw AuditWriteException.broken("the audit log " + file + " no longer holds record " + mine.seq()
                    + " where this airlock wrote it (byte " + mine.offset() + "): it was rewritten or replaced");
        }
    }

    private static String describe(IOException e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : e.getClass().getSimpleName()
                + ": " + message;
    }
}
