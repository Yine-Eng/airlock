package io.github.yineeng.airlock.core.io;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Writes files so that a reader, or a crash, never sees one half written.
 *
 * <p>The files get the same permissions as any file the process creates (on Linux and macOS, as
 * its umask allows). They are not made private to their owner: airlock and the person approving
 * calls may be different users, and each has to read what the other wrote.
 */
public final class AtomicFiles {

    private static final SecureRandom RANDOM = new SecureRandom();

    private AtomicFiles() {
    }

    /**
     * Writes the text as UTF-8 to a temporary file in the same folder, then moves it into place in
     * one step, replacing any file already there. Readers see the old file or the new one, never
     * part of either.
     */
    public static void writeString(Path path, String text) throws IOException {
        Path target = path.toAbsolutePath();
        Path temp = writeTemp(target, text);
        try {
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * Like {@link #writeString}, but never replaces a file: if one is already there, it is left as
     * it was. Readers still never see a half-written file.
     *
     * <p>On some systems the move checks for an existing file and then moves in two steps, so two
     * writers at the same instant could both succeed, the second replacing the first. That is acceptable for
     * what this is used for, a person's decision.
     *
     * @throws FileAlreadyExistsException if the file already exists
     */
    public static void writeNewString(Path path, String text) throws IOException {
        Path target = path.toAbsolutePath();
        Path temp = writeTemp(target, text);
        try {
            // Without REPLACE_EXISTING, the move refuses if the file is already there.
            Files.move(temp, target);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * A new file next to the target holding the text. Not {@code Files.createTempFile}: on Linux
     * and macOS that makes the file readable by its owner only.
     */
    private static Path writeTemp(Path target, String text) throws IOException {
        byte[] id = new byte[8];
        RANDOM.nextBytes(id);
        Path temp = target.resolveSibling("." + target.getFileName() + "." + HexFormat.of().formatHex(id) + ".tmp");
        try {
            Files.writeString(temp, text, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (FileAlreadyExistsException e) {
            throw e; // not ours to delete
        } catch (IOException e) {
            Files.deleteIfExists(temp);
            throw e;
        }
        return temp;
    }
}
