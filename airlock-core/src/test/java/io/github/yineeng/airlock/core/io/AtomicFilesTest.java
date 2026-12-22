package io.github.yineeng.airlock.core.io;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AtomicFilesTest {

    @TempDir
    Path dir;

    @Test
    void writeStringReplacesTheFileAndLeavesNothingElseBehind() throws IOException {
        Path file = dir.resolve("a.json");
        AtomicFiles.writeString(file, "first");
        AtomicFiles.writeString(file, "second");

        assertThat(file).hasContent("second");
        assertThat(names()).containsExactly("a.json");
    }

    @Test
    void writeNewStringCreatesTheFile() throws IOException {
        Path file = dir.resolve("a.json");
        AtomicFiles.writeNewString(file, "héllo\n");

        assertThat(Files.readString(file)).isEqualTo("héllo\n");
        assertThat(names()).containsExactly("a.json");
    }

    @Test
    void writeNewStringNeverReplacesAFile() throws IOException {
        Path file = dir.resolve("a.json");
        Files.writeString(file, "first");

        assertThatThrownBy(() -> AtomicFiles.writeNewString(file, "second"))
                .isInstanceOf(FileAlreadyExistsException.class);
        assertThat(file).hasContent("first");
        assertThat(names()).containsExactly("a.json");
    }

    /**
     * airlock and the person approving may be different users: a request file airlock writes, or a
     * decision the person writes, must be as readable as any file that user creates. (A file from
     * {@code Files.createTempFile} would be readable by its owner only.)
     */
    @Test
    void filesGetTheSamePermissionsAsAnyFileTheUserCreates() throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "POSIX permissions");
        Path plain = Files.writeString(dir.resolve("plain"), "x");
        Path replaced = dir.resolve("replaced");
        AtomicFiles.writeString(replaced, "x");
        Path created = dir.resolve("created");
        AtomicFiles.writeNewString(created, "x");

        assertThat(Files.getPosixFilePermissions(replaced)).isEqualTo(Files.getPosixFilePermissions(plain));
        assertThat(Files.getPosixFilePermissions(created)).isEqualTo(Files.getPosixFilePermissions(plain));
    }

    private java.util.List<String> names() throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }
}
