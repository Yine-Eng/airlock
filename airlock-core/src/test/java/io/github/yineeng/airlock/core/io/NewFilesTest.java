package io.github.yineeng.airlock.core.io;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.GuardrailCheck;
import io.github.yineeng.airlock.core.permission.ItemKind;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NewFilesTest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    /**
     * Every file and folder airlock writes, written by airlock's own code in a process with the
     * umask under test. With umask 000 the files would otherwise be 0666 and the folders 0777, so
     * any user could turn a rejection into an approval; with 002 the group could; with 077 the
     * person approving, if another user, could not read them.
     */
    @ParameterizedTest
    @ValueSource(strings = {"000", "002", "077"})
    void onLinuxAndMacosNobodyElseCanWriteAnythingAirlockWritesWhateverTheUmask(String umask) throws Exception {
        assumeTrue(unix(), "Linux or macOS");

        Process child = new ProcessBuilder("sh", "-c", "umask " + umask + " && exec \"$0\" -cp \"$1\" "
                + AirlockWritesChild.class.getName() + " \"$2\"", JAVA, System.getProperty("java.class.path"),
                dir.toString()).inheritIO().start();
        assertThat(child.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(child.exitValue()).isZero();

        Map<String, Integer> modes = new LinkedHashMap<>();
        for (String name : new String[] {"airlock.approvals", "airlock.approvals/requests",
                "airlock.approvals/decisions", "airlock.audit"}) {
            modes.put(name, mode(dir.resolve(name)));
        }
        for (String name : new String[] {"airlock.approvals/requests/000000000001.json",
                "airlock.approvals/decisions/000000000001.json", "airlock.lock", "airlock.audit/audit.jsonl",
                "airlock.audit/audit.lock"}) {
            modes.put(name, mode(dir.resolve(name)));
        }
        assertThat(modes).containsExactly(
                Map.entry("airlock.approvals", 0755),
                Map.entry("airlock.approvals/requests", 0755),
                Map.entry("airlock.approvals/decisions", 0755),
                Map.entry("airlock.audit", 0755),
                Map.entry("airlock.approvals/requests/000000000001.json", 0644),
                Map.entry("airlock.approvals/decisions/000000000001.json", 0644),
                Map.entry("airlock.lock", 0644),
                Map.entry("airlock.audit/audit.jsonl", 0644),
                Map.entry("airlock.audit/audit.lock", 0644));
    }

    @Test
    void createsTheFolderAndTheMissingFoldersAboveIt() throws IOException {
        Path folder = dir.resolve("airlock.approvals/decisions");

        NewFiles.createFolders(folder);
        NewFiles.createFolders(folder); // already there: nothing to do

        assertThat(folder).isDirectory();
    }

    @Test
    void aFileInTheWayOfAFolderIsAnError() throws IOException {
        Path file = Files.writeString(dir.resolve("airlock.audit"), "x");

        assertThatThrownBy(() -> NewFiles.createFolders(file)).isInstanceOf(FileAlreadyExistsException.class);
    }

    @Test
    void onLinuxAndMacosAFolderAlreadyThereKeepsItsMode() throws IOException {
        assumeTrue(unix(), "Linux or macOS");
        Path folder = Files.createDirectory(dir.resolve("airlock.audit"));
        Files.setAttribute(folder, "unix:mode", 0700);

        NewFiles.createFolders(folder);

        assertThat(mode(folder)).isEqualTo(0700);
    }

    /**
     * Item 2: an existing file is not made safe by being opened, so it is left as it is, for serve
     * to check and refuse.
     */
    @Test
    void onLinuxAndMacosAFileAlreadyThereIsLeftAsItIs() throws IOException {
        assumeTrue(unix(), "Linux or macOS");
        Path file = Files.writeString(dir.resolve("audit.jsonl"), "old records\n");
        Files.setAttribute(file, "unix:mode", 0666);

        NewFiles.createFileIfMissing(file);

        assertThat(mode(file)).isEqualTo(0666);
        assertThat(file).hasContent("old records");
        assertThatThrownBy(() -> NewFiles.createFile(file)).isInstanceOf(FileAlreadyExistsException.class);
    }

    /**
     * Item 4: in link/../x, ".." leads to the folder above where the link points. The permission
     * check follows the link that way, so the folder must be created there too, not where the
     * tidied path link/../x = x would put it.
     */
    @Test
    void aFolderIsCreatedWhereThePermissionCheckLookedEvenThroughALinkAndDotDot() throws IOException {
        assumeTrue(unix(), "symbolic links without special rights");
        Path real = Files.createDirectories(dir.resolve("real/deep"));
        Files.createSymbolicLink(dir.resolve("link"), real);
        Path path = dir.resolve("link/../x");
        GuardrailCheck check = GuardrailCheck.forThisMachine();
        Finding before = check.check(path, ItemKind.FOLDER);

        NewFiles.createFolders(path);

        Finding after = check.check(path, ItemKind.FOLDER);
        assertThat(dir.resolve("real/x")).isDirectory();
        assertThat(dir.resolve("x")).doesNotExist();
        assertThat(before.resolved()).isEqualTo(dir.resolve("real").toRealPath()); // where it would be created
        assertThat(after.resolved()).isEqualTo(dir.resolve("real/x").toRealPath());
    }

    private static boolean unix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("unix");
    }

    private static int mode(Path path) throws IOException {
        return (Integer) Files.getAttribute(path, "unix:mode", LinkOption.NOFOLLOW_LINKS) & 07777;
    }
}
