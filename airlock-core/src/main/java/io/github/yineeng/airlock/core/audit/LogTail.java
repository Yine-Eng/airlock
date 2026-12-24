package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.canonical.Sha256;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * What the end of an audit log holds, read from its bytes: where the chain goes on, and any
 * half-written line after the last complete one.
 *
 * <p>Everything is read and hashed as the bytes on disk. A line is only decoded, strictly, to check
 * that it is a record; its hash is always taken from its bytes.
 *
 * @param nextSeq the seq of the next record
 * @param prev the hash of the last complete line, or {@link AuditRecord#GENESIS} if there is none
 * @param fragmentOffset where the bytes after the last line break start
 * @param fragmentLength how many bytes follow the last line break: more than 0 means a half-written line
 * @param fragmentSha256 the SHA-256 of those bytes, or null if there are none
 */
record LogTail(long nextSeq, String prev, long fragmentOffset, long fragmentLength, String fragmentSha256) {

    private static final int CHUNK = 8192;

    /** Whether the file ends in a half-written line, with no line break after it. */
    boolean torn() {
        return fragmentLength > 0;
    }

    /**
     * Reads the end of the first {@code size} bytes of the log.
     *
     * @throws AuditWriteException of kind {@link AuditWriteException.Kind#BROKEN} if the last
     *     complete line is not a record this airlock can continue the chain from
     */
    static LogTail read(FileChannel channel, long size, Path file) throws AuditWriteException, IOException {
        long lastBreak = lastBreak(channel, 0, size);
        long fragmentOffset = lastBreak + 1;
        long fragmentLength = size - fragmentOffset;
        String fragmentSha256 = fragmentLength == 0 ? null : sha256(channel, fragmentOffset, size);
        if (lastBreak < 0) {
            return new LogTail(1, AuditRecord.GENESIS, fragmentOffset, fragmentLength, fragmentSha256);
        }
        // The last complete line ends at lastBreak. Look back no further than the longest line allowed.
        long searchFrom = Math.max(0, lastBreak - AuditRecord.MAX_LINE_BYTES - 1);
        long lineStart = lastBreak(channel, searchFrom, lastBreak) + 1;
        if (lineStart == 0 && searchFrom > 0) {
            throw cannotContinue(file, searchFrom, "longer than " + AuditRecord.MAX_LINE_BYTES + " bytes");
        }
        byte[] line = new byte[(int) (lastBreak - lineStart)];
        readFully(channel, ByteBuffer.wrap(line), lineStart);
        AuditRecord last;
        try {
            last = AuditRecord.parse(line);
        } catch (AuditFormatException e) {
            throw cannotContinue(file, lineStart, e.getMessage());
        }
        return new LogTail(last.seq() + 1, Sha256.hex(line), fragmentOffset, fragmentLength, fragmentSha256);
    }

    private static AuditWriteException cannotContinue(Path file, long offset, String problem) {
        return AuditWriteException.broken("the last line of the audit log " + file + " (at byte " + offset
                + ") is not a record airlock can continue from: " + problem);
    }

    /** The position of the last line break in [from, to), or -1 if there is none. */
    private static long lastBreak(FileChannel channel, long from, long to) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(CHUNK);
        long end = to;
        while (end > from) {
            int length = (int) Math.min(CHUNK, end - from);
            long start = end - length;
            buffer.clear().limit(length);
            readFully(channel, buffer, start);
            for (int i = length - 1; i >= 0; i--) {
                if (buffer.get(i) == '\n') {
                    return start + i;
                }
            }
            end = start;
        }
        return -1;
    }

    /** The SHA-256 of the bytes in [from, to), read a piece at a time. */
    private static String sha256(FileChannel channel, long from, long to) throws IOException {
        MessageDigest digest = digest();
        ByteBuffer buffer = ByteBuffer.allocate(CHUNK);
        for (long position = from; position < to; ) {
            buffer.clear().limit((int) Math.min(CHUNK, to - position));
            readFully(channel, buffer, position);
            position += buffer.limit();
            digest.update(buffer.flip());
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static MessageDigest digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        }
    }

    /** Fills the buffer from the given position. */
    static void readFully(FileChannel channel, ByteBuffer buffer, long position) throws IOException {
        while (buffer.hasRemaining()) {
            int read = channel.read(buffer, position);
            if (read < 0) {
                throw new EOFException("the file ended at byte " + position);
            }
            position += read;
        }
    }
}
