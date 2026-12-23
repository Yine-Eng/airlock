package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.canonical.Sha256;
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
import java.util.function.Consumer;

/**
 * Adds records to an audit log: the file {@value #FILE_NAME} in an audit folder, which several
 * airlock processes may share.
 *
 * <p>Each record is added under the lock in {@value #LOCK_NAME} ({@link AuditLock}), in this order:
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
 *       A decision record is therefore on disk before its call can be forwarded.
 * </ol>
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

    /** How long to wait for the lock before a record is refused. */
    public static final Duration LOCK_TIMEOUT = Duration.ofSeconds(5);

    /** How a batch of bytes gets into the file. Tests replace it to fail part way through. */
    interface Output {
        void write(FileChannel channel, ByteBuffer bytes, long position) throws IOException;
    }

    static final Output DIRECT = (channel, bytes, position) -> {
        while (bytes.hasRemaining()) {
            position += channel.write(bytes, position);
        }
    };

    /** The last record this airlock wrote: where it starts, and its bytes with the line break. */
    private record Written(long seq, long offset, byte[] bytes) {
    }

    private final Path file;
    private final Path lockFile;
    private final String instance;
    private final Consumer<String> notices;
    private final Clock clock;
    private final Duration lockTimeout;
    private final Output output;

    private Written mine;
    private AuditWriteException broken;
    private boolean stopped;

    private AuditLog(Path folder, String instance, Consumer<String> notices, Clock clock, Duration lockTimeout,
            Output output) {
        this.file = folder.resolve(FILE_NAME);
        this.lockFile = folder.resolve(LOCK_NAME);
        this.instance = AuditChecks.ref(instance, "instance");
        this.notices = Objects.requireNonNull(notices, "notices");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.lockTimeout = Objects.requireNonNull(lockTimeout, "lockTimeout");
        this.output = Objects.requireNonNull(output, "output");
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
            Duration lockTimeout, Output output) throws AuditWriteException {
        Objects.requireNonNull(start, "start");
        try {
            Files.createDirectories(folder);
        } catch (IOException e) {
            throw AuditWriteException.broken("could not create the audit folder " + folder + ": " + describe(e), e);
        }
        AuditLog log = new AuditLog(folder, instance, notices, clock, lockTimeout, output);
        synchronized (log) {
            log.write(start, true);
        }
        return log;
    }

    /** The log file. */
    public Path file() {
        return file;
    }

    /**
     * Adds a decision or result record and returns it as written.
     *
     * @throws AuditWriteException if it was not written; see {@link AuditWriteException#kind()}
     * @throws IllegalStateException if the log was stopped
     */
    public synchronized AuditRecord append(AuditEvent event) throws AuditWriteException {
        if (!(event instanceof CallDecision || event instanceof CallResult)) {
            throw new IllegalArgumentException("only decision and result records are added this way, not "
                    + event.type());
        }
        if (stopped) {
            throw new IllegalStateException("the audit log was stopped");
        }
        return write(event, false);
    }

    /**
     * Adds the stop record, after which nothing more can be added.
     *
     * @throws AuditWriteException if it was not written
     */
    public synchronized AuditRecord stop() throws AuditWriteException {
        if (stopped) {
            throw new IllegalStateException("the audit log was stopped");
        }
        stopped = true;
        return write(new Stop(), false);
    }

    private AuditRecord write(AuditEvent event, boolean opening) throws AuditWriteException {
        if (broken != null) {
            throw AuditWriteException.broken("the audit log stopped taking records earlier: " + broken.getMessage());
        }
        try (AuditLock.Held lock = AuditLock.acquire(lockFile, lockTimeout)) {
            return writeLocked(event, opening);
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
                output.write(channel, ByteBuffer.wrap(batch.toByteArray()), size);
                channel.force(true);
            } catch (IOException e) {
                throw AuditWriteException.broken("writing to the audit log " + file + " failed, perhaps part way: "
                        + describe(e) + " (the next airlock to start seals anything half-written)", e);
            }
            byte[] line = Arrays.copyOf(bytes, bytes.length + 1);
            line[bytes.length] = '\n';
            mine = new Written(seq, offset, line);

            if (opening && tail.nextSeq() == 1) {
                notices.accept("new audit log at " + file + " (if there was one before, it was deleted or moved)");
            }
            if (tail.torn()) {
                notices.accept("sealed a half-written line at byte " + tail.fragmentOffset() + " of " + file + " ("
                        + tail.fragmentLength() + " bytes, left by a writer that stopped mid-write)");
            }
            return record;
        }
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
