package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.audit.AuditReport.Outcome;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Checks a whole audit log, from its first byte to its end as it was when the check began.
 *
 * <p>This walks the file on its own, sharing no code with the writer ({@link AuditLog},
 * {@link LogTail}) apart from the record format, so that one mistake cannot hide in both. It checks:
 * <ul>
 *   <li><b>The chain</b>, on the bytes as stored: seqs count up from 1 with no gap, and each
 *       {@code prev} is the SHA-256 of the line before it in the chain.
 *   <li><b>Every line</b>: each is a record exactly as airlock writes it, except a line that the
 *       record right after it seals as torn. A sealed line is checked only by its bytes, never
 *       read as a record: the torn record must give its offset, length and SHA-256 exactly.
 *   <li><b>Results</b>: each result names an earlier decision of the same ref, tool and airlock
 *       instance whose call was forwarded, and each decision has at most one result.
 *   <li><b>Instances</b>: an airlock instance starts once. Its decisions, results and stop come
 *       after its start and before its stop. Only a torn record may come before the start of the
 *       instance that wrote it, and then that start must follow it at once.
 * </ul>
 *
 * <p>From a record of an unknown format version on, what records say is not checked, but the chain
 * still is, to the end of the file: every format version keeps the top-level {@code seq} and
 * {@code prev} with the same meaning (ADR 0013), so a line whose {@code seq} or {@code prev} is
 * missing, unreadable or wrong is damage. Only a chain intact to the end makes the outcome
 * {@link Outcome#UNSUPPORTED}. A log with no records at all is {@link Outcome#NO_RECORDS}.
 *
 * <p>A forwarded call with no result, and an airlock with no stop record, are notes, never damage:
 * the call may still be running in a live log, or airlock may have been killed.
 *
 * <p>The check reads a snapshot: it takes the lock shared just long enough to read the file's
 * length, so no record is half-written at that moment, and checks up to that length. Records added
 * meanwhile are not looked at. A line is never read into memory past {@link AuditRecord#MAX_LINE_BYTES};
 * a longer one is only hashed as it streams past.
 */
public final class AuditVerifier {

    private static final int CHUNK = 64 * 1024;

    /** How every torn record ends: its type and version are the last keys in RFC 8785 order. */
    private static final byte[] TORN_ENDING = ",\"type\":\"torn\",\"version\":1}".getBytes(StandardCharsets.UTF_8);

    /** Reads lines of a format this airlock cannot fully read. Two keys of one name make a line unreadable. */
    private static final JsonMapper LENIENT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private AuditVerifier() {
    }

    /**
     * Checks the log in the given audit folder.
     *
     * @param expected a head saved earlier, which the log must still contain with the same hash; or null
     * @throws NoSuchFileException if there is no log
     * @throws IOException if it cannot be read, or stayed locked by a writer for the whole time
     */
    public static AuditReport verify(Path folder, AuditHead expected, Duration lockTimeout) throws IOException {
        Path file = folder.resolve(AuditLog.FILE_NAME);
        long size = snapshotSize(folder, file, lockTimeout);
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            return new Walk(new Lines(channel, size), expected).run();
        }
    }

    /** The log's length at a moment when no writer holds the lock, so no record is half-written. */
    private static long snapshotSize(Path folder, Path file, Duration lockTimeout) throws IOException {
        AuditLock.Held lock;
        try {
            lock = AuditLock.acquireShared(folder.resolve(AuditLog.LOCK_NAME), lockTimeout);
        } catch (NoSuchFileException e) {
            // No writer has ever taken the lock here: a writer creates the lock file before the log.
            return Files.size(file);
        }
        if (lock == null) {
            throw new IOException("the audit log stayed busy for " + lockTimeout.toMillis() + " ms, so it could"
                    + " not be read as it stood at one moment");
        }
        try (lock) {
            return Files.size(file);
        }
    }

    public static AuditReport verify(Path folder, AuditHead expected) throws IOException {
        return verify(folder, expected, AuditLog.LOCK_TIMEOUT);
    }

    /** A line of the file: where it starts, its length and hash, and its bytes if it is short enough to read. */
    private record Line(long number, long offset, long length, String sha256, byte[] bytes) {
        String where() {
            return "line " + number + " (byte " + offset + ")";
        }
    }

    /** Reads the file a line at a time, up to the snapshot's length, holding at most one line's bytes. */
    private static final class Lines {
        private final FileChannel channel;
        private final long size;
        private final ByteBuffer buffer = ByteBuffer.allocate(CHUNK).limit(0);
        private long position;
        private long number;
        /** Bytes after the last line break, if the snapshot ends mid-line. */
        Line unfinished;
        /** The file got shorter than the snapshot while it was read. */
        boolean shrank;

        Lines(FileChannel channel, long size) {
            this.channel = channel;
            this.size = size;
        }

        Line next() throws IOException {
            long offset = position;
            MessageDigest digest = sha256();
            ByteArrayOutputStream kept = new ByteArrayOutputStream();
            while (true) {
                if (!buffer.hasRemaining() && (position >= size || !fill())) {
                    if (position > offset) {
                        unfinished = new Line(++number, offset, position - offset,
                                HexFormat.of().formatHex(digest.digest()), null);
                    }
                    return null;
                }
                int start = buffer.position();
                int end = buffer.limit();
                int at = start;
                while (at < end && buffer.get(at) != '\n') {
                    at++;
                }
                digest.update(buffer.array(), start, at - start);
                if (kept != null) {
                    kept.write(buffer.array(), start, at - start);
                    if (kept.size() > AuditRecord.MAX_LINE_BYTES) {
                        // Too long to be a record: from here on it is only hashed.
                        kept = null;
                    }
                }
                position += at - start;
                buffer.position(at);
                if (at < end) {
                    buffer.get();
                    position++;
                    return new Line(++number, offset, position - 1 - offset, HexFormat.of().formatHex(digest.digest()),
                            kept == null ? null : kept.toByteArray());
                }
            }
        }

        private boolean fill() throws IOException {
            buffer.clear().limit((int) Math.min(CHUNK, size - position));
            int read = channel.read(buffer, position);
            if (read <= 0) {
                shrank = true;
                buffer.limit(0);
                return false;
            }
            buffer.flip();
            return true;
        }
    }

    /** A forwarded call that has no result yet. */
    private record Call(long seq, String ref, String tool, String instance) {
    }

    /** One pass over the lines. */
    private static final class Walk {
        private final Lines lines;
        private final AuditHead expected;

        private long nextSeq = 1;
        private String lastHash = AuditRecord.GENESIS;
        private long records;
        private long starts;
        private long stops;
        private long sealed;
        private AuditHead head;
        private boolean expectedSeen;
        private Outcome outcome;
        private String problem;

        private final BitSet decisions = new BitSet();
        private final BitSet resulted = new BitSet();
        private final Map<Long, Call> waiting = new LinkedHashMap<>();
        /** Instances that started and have not stopped, with the seq of their start. */
        private final Map<String, Long> running = new LinkedHashMap<>();
        /** Every instance that started, with the seq of its start. */
        private final Map<String, Long> started = new HashMap<>();
        /** Instances that stopped, with the seq of their stop. */
        private final Map<String, Long> stopped = new HashMap<>();
        /** The instance of a torn record that came before its start, while that start is still to come. */
        private String tornBefore;
        /** The first record of an unknown version; from it on only the chain is checked. */
        private Line unknown;
        private String unknownMessage;

        Walk(Lines lines, AuditHead expected) {
            this.lines = lines;
            this.expected = expected;
        }

        AuditReport run() throws IOException {
            Line current = lines.next();
            while (current != null && outcome == null) {
                Line next = lines.next();
                Seal seal = next == null ? null : sealing(current, next);
                if (seal != null) {
                    checkSealed(current, next, seal);
                    if (outcome == null) {
                        if (seal.record() == null && unknown == null) {
                            beginUnknown(next);
                        } else if (unknown != null || seal.record() == null) {
                            chainOnly(next);
                        } else {
                            accept(next, seal.record());
                        }
                    }
                    current = lines.next();
                } else {
                    record(current);
                    current = next;
                }
            }
            if (outcome == null && tornBefore != null && lines.unfinished == null) {
                fail("the log ends in a torn record from airlock " + tornBefore + ", which never started:"
                        + " a writer always follows such a torn record with its start record");
            }
            if (outcome == null && lines.shrank) {
                fail("the log got shorter while it was checked: it was cut");
            }
            if (outcome == null && expected != null && !expectedSeen) {
                fail("the log ends at record " + (nextSeq - 1) + ", before the expected head " + expected.seq()
                        + ": records were cut from the end");
            }
            if (outcome == null && lines.unfinished != null) {
                outcome = Outcome.UNFINISHED;
                problem = "the last line, " + lines.unfinished.where() + ", has no line break and no torn record"
                        + " seals it (" + lines.unfinished.length() + " bytes): a writer may have stopped"
                        + " mid-write, which is not proof of tampering";
            }
            if (outcome == null && unknown != null) {
                outcome = Outcome.UNSUPPORTED;
                problem = unknown.where() + ": " + unknownMessage + "; the chain was checked to the end of the log,"
                        + " but what the records say was not checked from there on";
            }
            if (outcome == null && records == 0) {
                outcome = Outcome.NO_RECORDS;
                problem = "the log has no records";
            }
            // From an unknown version on, a missing result or stop may well be in the unchecked part.
            List<String> notes = unknown == null && outcome != Outcome.DAMAGED ? notes() : List.of();
            return new AuditReport(outcome == null ? Outcome.INTACT : outcome, problem, records, starts, stops,
                    sealed, head, notes);
        }

        /**
         * A torn record that seals a half-written line: the offset, length and SHA-256 it gives, and the
         * record itself if it is of the version this airlock reads.
         */
        private record Seal(long offset, long length, String sha256, AuditRecord record) {
        }

        /**
         * The torn record on {@code next}, if it seals {@code line}. Looks at {@code line} by its bytes
         * only. After an unknown version, a torn record of a newer version seals a line too, if it
         * gives the same fields; it is then still checked by the same rule.
         */
        private Seal sealing(Line line, Line next) {
            if (next.bytes() == null) {
                return null;
            }
            if (endsWith(next.bytes(), TORN_ENDING)) {
                try {
                    AuditRecord record = AuditRecord.parse(next.bytes());
                    if (record.event() instanceof Torn torn && torn.offset() == line.offset()) {
                        return new Seal(torn.offset(), torn.length(), torn.sha256(), record);
                    }
                } catch (AuditFormatException e) {
                    // Not a torn record of this version.
                }
            }
            JsonNode node = leniently(next.bytes());
            Long version = node == null ? null : number(node.get("version"));
            boolean newer = version != null && version != AuditRecord.VERSION;
            if (node == null || !(unknown != null || newer) || !"torn".equals(text(node.get("type")))) {
                return null;
            }
            Long offset = number(node.get("offset"));
            Long length = number(node.get("length"));
            String sha256 = text(node.get("sha256"));
            return offset != null && offset == line.offset() && length != null && sha256 != null
                    ? new Seal(offset, length, sha256, null) : null;
        }

        private void checkSealed(Line line, Line sealLine, Seal seal) {
            if (seal.length() != line.length()) {
                fail(sealLine.where() + " seals " + seal.length() + " bytes at byte " + seal.offset()
                        + ", but the line there has " + line.length());
            } else if (!seal.sha256().equals(line.sha256())) {
                fail(sealLine.where() + " seals the line at byte " + seal.offset()
                        + ", but that line's bytes have changed since");
            } else {
                sealed++;
            }
        }

        /** A line that must be a record of the chain. */
        private void record(Line line) {
            if (line.bytes() == null) {
                fail(line.where() + " is longer than " + AuditRecord.MAX_LINE_BYTES
                        + " bytes and no torn record seals it");
                return;
            }
            if (unknown != null) {
                chainOnly(line);
                return;
            }
            AuditRecord record;
            try {
                record = AuditRecord.parse(line.bytes());
            } catch (AuditFormatException e) {
                if (e.unsupportedVersion()) {
                    beginUnknown(line);
                } else {
                    fail(line.where() + " is not a record as airlock writes it: " + e.getMessage());
                }
                return;
            }
            if (record.event() instanceof Torn torn) {
                fail(line.where() + " is a torn record for byte " + torn.offset()
                        + ", but no unsealed line starts there just before it");
                return;
            }
            accept(line, record);
        }

        /** Adds a record to the chain, checking its place and what it says. */
        private void accept(Line line, AuditRecord record) {
            if (!inPlace(line, record.seq(), record.prev()) || !byItsInstance(line, record)) {
                return;
            }
            switch (record.event()) {
                case Start start -> {
                    starts++;
                    running.put(record.instance(), record.seq());
                    started.put(record.instance(), record.seq());
                }
                case Stop stop -> {
                    stops++;
                    running.remove(record.instance());
                    stopped.put(record.instance(), record.seq());
                }
                case CallDecision decision -> {
                    decisions.set(index(record.seq()));
                    if (decision.forwarded()) {
                        waiting.put(record.seq(), new Call(record.seq(), decision.ref(), decision.tool(),
                                record.instance()));
                    }
                }
                case CallResult result -> checkResult(line, record, result);
                case Torn torn -> {
                    // Counted by checkSealed.
                }
            }
            if (outcome != null) {
                return;
            }
            advance(line, record.seq());
        }

        /** Whether a record has the next seq and follows the record before it. */
        private boolean inPlace(Line line, long seq, String prev) {
            if (seq != nextSeq) {
                fail(line.where() + " has seq " + seq + " where " + nextSeq + " was expected: a record"
                        + " was removed, added or moved");
                return false;
            }
            if (!prev.equals(lastHash)) {
                fail(line.where() + ", record " + seq + ": prev does not match the hash of the record"
                        + " before it: a record was changed, removed, added or moved");
                return false;
            }
            return true;
        }

        /**
         * Whether the record's airlock instance could have written it: a start from an instance that
         * never started before; anything else from an instance that started and has not stopped,
         * except a torn record just before its instance's start.
         */
        private boolean byItsInstance(Line line, AuditRecord record) {
            String instance = record.instance();
            String what = line.where() + ", record " + record.seq() + ": airlock " + instance;
            boolean isStart = record.event() instanceof Start;
            if (tornBefore != null) {
                String torn = tornBefore;
                tornBefore = null;
                if (!isStart || !instance.equals(torn)) {
                    fail(line.where() + ", record " + record.seq() + ": the torn record before it came from airlock "
                            + torn + ", which had not started, so the next record must be that airlock's start");
                    return false;
                }
            }
            if (isStart) {
                Long before = started.get(instance);
                if (before != null) {
                    fail(what + " starts a second time (it started in record " + before + ")");
                    return false;
                }
                return true;
            }
            if (running.containsKey(instance)) {
                return true;
            }
            if (record.event() instanceof Torn && !started.containsKey(instance)) {
                tornBefore = instance;
                return true;
            }
            Long stop = stopped.get(instance);
            fail(what + (stop != null ? " stopped in record " + stop : " has no start record before it")
                    + ", so it could not have written this " + record.event().type() + " record");
            return false;
        }

        /** The first record of an unknown version: from it on, only the chain is checked. */
        private void beginUnknown(Line line) {
            unknown = line;
            try {
                AuditRecord.parse(line.bytes());
                unknownMessage = "a record of an unknown version";
            } catch (AuditFormatException e) {
                unknownMessage = e.getMessage();
            }
            chainOnly(line);
        }

        /**
         * A line from an unknown version on: only its place in the chain is checked, by the top-level
         * {@code seq} and {@code prev} that every format version keeps.
         */
        private void chainOnly(Line line) {
            JsonNode node = leniently(line.bytes());
            Long seq = node == null ? null : number(node.get("seq"));
            String prev = node == null ? null : text(node.get("prev"));
            if (seq == null || prev == null) {
                fail(line.where() + " has no readable " + (seq == null ? "seq" : "prev")
                        + ", which every version of the record format keeps: the line was changed");
                return;
            }
            if (inPlace(line, seq, prev)) {
                advance(line, seq);
            }
        }

        /** Makes a record that was checked the last one of the chain. */
        private void advance(Line line, long seq) {
            records++;
            nextSeq++;
            lastHash = line.sha256();
            head = new AuditHead(seq, line.sha256());
            if (expected != null && expected.seq() == seq) {
                expectedSeen = true;
                if (!expected.sha256().equals(line.sha256())) {
                    fail("record " + seq + " has hash " + line.sha256() + ", not the expected head's "
                            + expected.sha256() + ": the log was rewritten up to there");
                }
            }
        }

        private void checkResult(Line line, AuditRecord record, CallResult result) {
            long d = result.decisionSeq();
            String what = line.where() + ", the result in record " + record.seq() + ", ";
            Call call = waiting.get(d);
            if (call == null) {
                if (resulted.get(index(d))) {
                    fail(what + "is a second result for the call decided in record " + d);
                } else if (decisions.get(index(d))) {
                    fail(what + "names record " + d + ", a decision whose call was not forwarded");
                } else {
                    fail(what + "names record " + d + ", which is not a decision");
                }
                return;
            }
            if (!call.ref().equals(result.ref()) || !call.tool().equals(result.tool())
                    || !call.instance().equals(record.instance())) {
                fail(what + "does not match the call decided in record " + d + " (ref, tool or airlock instance"
                        + " differ)");
                return;
            }
            waiting.remove(d);
            resulted.set(index(d));
        }

        private List<String> notes() {
            List<String> notes = new ArrayList<>();
            for (Call call : waiting.values()) {
                notes.add(stopped.containsKey(call.instance())
                        ? "the call decided in record " + call.seq() + " (ref " + call.ref() + ", tool " + call.tool()
                                + ") was forwarded but has no result record"
                        : "the call decided in record " + call.seq() + " (ref " + call.ref() + ", tool " + call.tool()
                                + ") has no result yet: it may still be running, or airlock " + call.instance()
                                + " stopped without a stop record");
            }
            running.forEach((instance, seq) -> notes.add("airlock " + instance + " started in record " + seq
                    + " and has no stop record: it is still running, or it was killed or crashed"));
            return notes;
        }

        private void fail(String what) {
            outcome = Outcome.DAMAGED;
            problem = what;
        }

        private static int index(long seq) {
            // Over two thousand million records would be a log of hundreds of gigabytes.
            return Math.toIntExact(seq);
        }
    }

    /** A line read as JSON without the record format's rules, or null if it is not a JSON object. */
    private static JsonNode leniently(byte[] line) {
        try {
            JsonNode node = LENIENT.readTree(line);
            return node != null && node.isObject() ? node : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** A whole number that fits a long, or null. */
    private static Long number(JsonNode node) {
        return node != null && node.isIntegralNumber() && node.canConvertToLong() ? node.longValue() : null;
    }

    /** A string, or null. */
    private static String text(JsonNode node) {
        return node != null && node.isString() ? node.asString() : null;
    }

    private static boolean endsWith(byte[] bytes, byte[] ending) {
        if (bytes.length < ending.length) {
            return false;
        }
        for (int i = 0; i < ending.length; i++) {
            if (bytes[bytes.length - ending.length + i] != ending[i]) {
                return false;
            }
        }
        return true;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        }
    }
}
