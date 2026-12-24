package io.github.yineeng.airlock.core.io;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** Creates the folders airlock keeps its files in. */
public final class Folders {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> READABLE = PosixFilePermissions.fromString("rwxr-xr-x");

    private Folders() {
    }

    /**
     * Creates the folder and any missing folders above it. On Linux and macOS each new folder gets
     * mode 0755, whatever the umask: everyone may read it, nobody but its owner may add to it.
     * Otherwise airlock could create a folder, and then refuse it at the next start. On Windows a
     * new folder takes its permissions from the folder above, which airlock has checked.
     *
     * <p>A folder that is already there is left as it is; airlock checks it.
     */
    public static void create(Path folder) throws IOException {
        Path absolute = folder.toAbsolutePath().normalize();
        if (Files.isDirectory(absolute)) {
            return;
        }
        if (absolute.getParent() != null) {
            create(absolute.getParent());
        }
        try {
            if (POSIX) {
                // The umask can only take bits away from 0700, so nobody else can add to the new
                // folder before the next line widens it to exactly 0755.
                Files.createDirectory(absolute, PosixFilePermissions.asFileAttribute(OWNER_ONLY));
                Files.setPosixFilePermissions(absolute, READABLE);
            } else {
                Files.createDirectory(absolute);
            }
        } catch (FileAlreadyExistsException e) {
            if (!Files.isDirectory(absolute)) {
                throw e;
            }
            // made at the same moment by another process; airlock checks it afterwards
        }
    }
}
