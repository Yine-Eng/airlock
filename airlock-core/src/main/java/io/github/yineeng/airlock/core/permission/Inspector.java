package io.github.yineeng.airlock.core.permission;

import java.io.IOException;
import java.nio.file.Path;

/** Reads permissions. The real one reads the disk; tests stand in for owners they cannot be. */
interface Inspector {

    /**
     * Who owns the file or folder and who may change it, without following a link.
     *
     * @throws IOException if they cannot be read, or the drive keeps none (FAT, exFAT)
     */
    Access access(Path path) throws IOException;

    /** Whether airlock's own user may write it now, as the system answers. */
    boolean writable(Path path);
}
