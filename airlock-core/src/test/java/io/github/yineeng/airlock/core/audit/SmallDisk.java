package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.time.Clock;
import java.util.function.Consumer;

/**
 * A disk with a number of free bytes, for tests: a write that needs more writes what fits, then
 * fails as a full disk does. Public so that the proxy's tests can run a real audit log on it.
 */
public final class SmallDisk implements AuditLog.Disk {

    volatile long free = Long.MAX_VALUE;

    /** Sets how many bytes can still be written. {@link Long#MAX_VALUE} means as many as needed. */
    public void setFree(long bytes) {
        free = bytes;
    }

    /** Opens a real audit log that writes through this disk, as {@link AuditLog#open} does. */
    public AuditLog open(Path folder, String instance, Start start, Consumer<String> notices)
            throws AuditWriteException {
        return AuditLog.open(folder, instance, start, notices, Clock.systemUTC(), AuditLog.LOCK_TIMEOUT, this);
    }

    @Override
    public void write(FileChannel channel, ByteBuffer bytes, long position) throws IOException {
        if (bytes.remaining() <= free) {
            free -= bytes.remaining();
            AuditLog.DIRECT.write(channel, bytes, position);
            return;
        }
        ByteBuffer part = bytes.duplicate();
        part.limit(bytes.position() + (int) free);
        free = 0;
        AuditLog.DIRECT.write(channel, part, position);
        throw new IOException("No space left on device");
    }
}
