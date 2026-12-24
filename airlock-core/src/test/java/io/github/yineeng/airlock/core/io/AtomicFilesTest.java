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
     * airlock and the person approving may be different users: each must be able to read what the
     * other wrote, and nobody else may change it. Replacing a file does not keep the old file's
     * permissions, so a lockfile an older airlock left as 0666 becomes 0644 when it is written
     * again. The umask cases are in {@link NewFilesTest}.
     */
    @Test
    void onLinuxAndMacosFilesAre0644AndAReplacedFileDoesNotKeepItsOldMode() throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"), "Linux or macOS");
        Path replaced = Files.writeString(dir.resolve("replaced"), "old");
        Files.setAttribute(replaced, "unix:mode", 0666);
        AtomicFiles.writeString(replaced, "x");
        Path created = dir.resolve("created");
        AtomicFiles.writeNewString(created, "x");

        assertThat(Files.getAttribute(replaced, "unix:mode")).isEqualTo(0100644);
        assertThat(Files.getAttribute(created, "unix:mode")).isEqualTo(0100644);
    }

    private java.util.List<String> names() throws IOException {
        try (Stream<Path> files = Files.list(dir)) {
            return files.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }
}
