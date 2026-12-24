package io.github.yineeng.airlock.core.io;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/**
 * Creates every file and folder airlock writes: the lockfile, request and decision files, the
 * audit log and its lock file, and the folders they are kept in.
 *
 * <p>On Linux and macOS nobody but the owner can ever change one: a folder gets mode 0755 and a
 * file 0644, whatever the umask. Each is created with those bits as its starting permissions. The
 * umask can only take bits away from them, never add any, so there is no moment when anyone else
 * can write to it. The bits the umask took are then given back, so that the person approving
 * calls, who may be another user, can still read what airlock wrote. Without this, a umask of 000
 * would make files anyone can change, and airlock would refuse its own folders at the next start.
 *
 * <p>On Windows a new file or folder takes its permissions from the folder it is created in,
 * which airlock has checked.
 *
 * <p>Something already there is left as it is; airlock checks it.
 */
public final class NewFiles {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    private static final Set<PosixFilePermission> FOLDER = PosixFilePermissions.fromString("rwxr-xr-x");
    private static final Set<PosixFilePermission> FILE = PosixFilePermissions.fromString("rw-r--r--");

    private NewFiles() {
    }

    /**
     * Creates the folder and any missing folders above it.
     *
     * <p>The path is not tidied first: in {@code link/../x}, ".." leads to the folder above where
     * the link points, as the system and airlock's permission check both see it, not back to the
     * link's own folder. Tidying the path would create the folder somewhere other than where it
     * was checked.
     *
     * @throws FileAlreadyExistsException if something that is not a folder is in the way
     */
    public static void createFolders(Path folder) throws IOException {
        Path absolute = folder.toAbsolutePath();
        if (Files.isDirectory(absolute)) {
            return;
        }
        if (absolute.getParent() != null) {
            createFolders(absolute.getParent());
        }
        try {
            if (POSIX) {
                Files.createDirectory(absolute, PosixFilePermissions.asFileAttribute(FOLDER));
                Files.setPosixFilePermissions(absolute, FOLDER);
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

    /**
     * Creates an empty file.
     *
     * @throws FileAlreadyExistsException if anything is already there; it is left as it was
     */
    public static void createFile(Path file) throws IOException {
        if (POSIX) {
            Files.createFile(file, fileMode());
            try {
                Files.setPosixFilePermissions(file, FILE);
            } catch (IOException e) {
                Files.deleteIfExists(file);
                throw e;
            }
        } else {
            Files.createFile(file);
        }
    }

    /** Creates an empty file unless something is already there, which is then left as it was. */
    public static void createFileIfMissing(Path file) throws IOException {
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            createFile(file);
        } catch (FileAlreadyExistsException e) {
            // made at the same moment by another airlock
        }
    }

    private static FileAttribute<Set<PosixFilePermission>> fileMode() {
        return PosixFilePermissions.asFileAttribute(FILE);
    }
}
