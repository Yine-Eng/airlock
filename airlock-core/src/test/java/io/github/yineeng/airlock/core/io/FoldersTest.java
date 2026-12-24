package io.github.yineeng.airlock.core.io;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class FoldersTest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    @Test
    void createsTheFolderAndTheMissingFoldersAboveIt() throws IOException {
        Path folder = dir.resolve("airlock.approvals/decisions");

        Folders.create(folder);
        Folders.create(folder); // already there: nothing to do

        assertThat(folder).isDirectory();
    }

    @Test
    void aFileInTheWayIsAnError() throws IOException {
        Path file = Files.writeString(dir.resolve("airlock.audit"), "x");

        assertThatThrownBy(() -> Folders.create(file)).isInstanceOf(FileAlreadyExistsException.class);
    }

    /**
     * Item 5: whatever the umask, a folder airlock creates is 0755. With umask 000 it would
     * otherwise be 0777, which airlock then refuses; with 077 the person could not read it.
     */
    @ParameterizedTest
    @ValueSource(strings = {"000", "002", "077"})
    void onLinuxAndMacosEveryNewFolderIs0755WhateverTheUmask(String umask) throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"), "Linux or macOS");
        Path folder = dir.resolve("airlock.approvals/decisions");

        Process child = new ProcessBuilder("sh", "-c", "umask " + umask + " && exec \"$0\" -cp \"$1\" "
                + FoldersChild.class.getName() + " \"$2\"", JAVA, System.getProperty("java.class.path"), folder.toString())
                .inheritIO().start();
        assertThat(child.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(child.exitValue()).isZero();

        assertThat(mode(folder.getParent())).isEqualTo(0755);
        assertThat(mode(folder)).isEqualTo(0755);
    }

    @Test
    void onLinuxAndMacosAFolderAlreadyThereKeepsItsMode() throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"), "Linux or macOS");
        Path folder = Files.createDirectory(dir.resolve("airlock.audit"));
        Files.setAttribute(folder, "unix:mode", 0700);

        Folders.create(folder);

        assertThat(mode(folder)).isEqualTo(0700);
    }

    private static int mode(Path path) throws IOException {
        return (Integer) Files.getAttribute(path, "unix:mode", LinkOption.NOFOLLOW_LINKS) & 07777;
    }
}
