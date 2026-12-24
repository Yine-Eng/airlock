package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * airlock refuses guardrail files others could change: exit code 2, every reason on stderr, and
 * no upstream started. The upstream here only leaves a marker file, so its absence shows it never
 * ran.
 */
class PermissionE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    private String argFileRef;
    private Path config;
    private Path policy;
    private Path marker;

    @BeforeEach
    void setUp() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
        marker = dir.resolve("upstream-started");
        policy = Files.writeString(dir.resolve("policy.yaml"), "version: 1\nrules: []\n");
        Files.writeString(dir.resolve("airlock.lock"), "{\"version\":1,\"tools\":{}}\n");
        config = Files.writeString(dir.resolve("airlock.yaml"), """
                policy: policy.yaml
                upstreams:
                  - id: marker
                    command: '%s'
                    args: ['%s', '%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, MarkerUpstream.class.getName(),
                marker.toString().replace('\\', '/')));
    }

    /** The other tests rely on the marker: here the checks pass, so the upstream does start. */
    @Test
    void whenTheChecksPassTheUpstreamStartsAndTheOwnersAreNamed() throws Exception {
        Result result = run("serve");

        assertThat(marker).as(result.stderr).exists();
        assertThat(result.stderr)
                .contains("airlock: guardrail owners: config ")
                .contains("airlock: warning: the user airlock runs as can change " + config + ", " + policy + ", "
                        + dir.resolve("airlock.lock"))
                .contains("airlock: warning: airlock can write to " + dir.resolve("airlock.approvals").resolve("decisions"))
                .doesNotContain("unsafe permissions")
                // the requests and audit folders are meant to be airlock's to write
                .doesNotContain("can write to " + dir.resolve("airlock.approvals").resolve("requests"))
                .doesNotContain("can write to " + dir.resolve("airlock.audit"));
    }

    @Test
    void aPolicyOthersCanChangeStopsServeBeforeAnythingIsCreatedOrStarted() throws Exception {
        OthersCanWrite.allow(policy);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + policy.toRealPath());
        assertThat(marker).doesNotExist();
        assertThat(dir.resolve("airlock.approvals")).doesNotExist();
        assertThat(dir.resolve("airlock.audit")).doesNotExist();
    }

    /** The config names the programs airlock runs: it is refused before it is even read. */
    @Test
    void aConfigOthersCanChangeIsRefusedBeforeItIsRead() throws Exception {
        Files.writeString(config, "this: [is not valid", StandardCharsets.UTF_8);
        OthersCanWrite.allow(config);

        Result result = run("serve");

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + config.toRealPath())
                .doesNotContain("invalid config");
    }

    @Test
    void aDecisionsFolderOthersCanAddToStopsServe() throws Exception {
        Path decisions = Files.createDirectories(dir.resolve("airlock.approvals").resolve("decisions"));
        OthersCanWrite.allow(decisions);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + decisions.toRealPath());
        assertThat(marker).doesNotExist();
        assertThat(dir.resolve("airlock.audit")).doesNotExist();
    }

    /** Item 3: a fake request in requests/ could get a person to approve something they never meant to. */
    @Test
    void aRequestsFolderOthersCanAddToStopsServe() throws Exception {
        Path requests = Files.createDirectories(dir.resolve("airlock.approvals").resolve("requests"));
        OthersCanWrite.allow(requests);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + requests.toRealPath());
        assertThat(marker).doesNotExist();
        assertThat(dir.resolve("airlock.audit")).doesNotExist();
    }

    /**
     * Item 2: airlock writes to the audit log and its lock file in place, so files an older airlock
     * left that others can change are refused, not used.
     */
    @ParameterizedTest
    @ValueSource(strings = {"audit.jsonl", "audit.lock"})
    void anAuditFileOthersCanChangeStopsServe(String name) throws Exception {
        Path file = Files.createFile(Files.createDirectory(dir.resolve("airlock.audit")).resolve(name));
        OthersCanWrite.allow(file);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + file.toRealPath());
        assertThat(marker).doesNotExist();
        assertThat(file).isEmptyFile();
    }

    /**
     * A sticky folder anyone can write, like /tmp, may hold the config, but nothing is created in
     * it: anyone could have made airlock.approvals there first.
     */
    @Test
    void onLinuxAndMacosNothingIsCreatedInASharedStickyFolder() throws Exception {
        assumeTrue(OthersCanWrite.POSIX, "Linux or macOS");
        Files.setAttribute(dir, "unix:mode", 01777);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("create " + dir.toRealPath().resolve("airlock.approvals") + " first")
                .doesNotContain("chmod");
        assertThat(marker).doesNotExist();
        assertThat(dir.resolve("airlock.approvals")).doesNotExist();
        assertThat(dir.resolve("airlock.audit")).doesNotExist();
    }

    /**
     * Why what airlock creates is checked again: on Windows an entry can apply only to folders
     * created later. The approvals folder passes, but the decisions folder airlock creates in it
     * would let Users add approvals.
     */
    @Test
    void onWindowsAFolderAirlockCreatedIsCheckedAgain() throws Exception {
        assumeTrue(!OthersCanWrite.POSIX, "Windows");
        Path approvals = Files.createDirectory(dir.resolve("airlock.approvals"));
        AclFileAttributeView view = Files.getFileAttributeView(approvals, AclFileAttributeView.class);
        List<AclEntry> entries = new ArrayList<>(view.getAcl());
        entries.addFirst(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
                .setPrincipal(FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("BUILTIN\\Users"))
                .setFlags(AclEntryFlag.DIRECTORY_INHERIT, AclEntryFlag.INHERIT_ONLY)
                .setPermissions(AclEntryPermission.WRITE_DATA).build());
        view.setAcl(entries);

        Result result = run("serve");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + approvals.toRealPath().resolve("decisions")
                + " lets BUILTIN\\Users write data");
        assertThat(approvals.resolve("decisions")).isDirectory();
        assertThat(marker).doesNotExist();
    }

    @Test
    void aPolicyOthersCanChangeStopsLockBeforeAnyUpstreamStarts() throws Exception {
        Files.delete(dir.resolve("airlock.lock"));
        OthersCanWrite.allow(policy);

        Result result = run("lock");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: unsafe permissions: " + policy.toRealPath());
        assertThat(marker).doesNotExist();
        assertThat(dir.resolve("airlock.lock")).doesNotExist();
    }

    private record Result(int exitCode, String stderr) {
    }

    private Result run(String command) throws IOException, InterruptedException {
        Path err = dir.resolve(command + "-stderr.log");
        Process process = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), command,
                "--config", config.toString())
                .redirectOutput(dir.resolve(command + "-stdout.log").toFile())
                .redirectError(err.toFile())
                .start();
        try {
            assertThat(process.waitFor(60, TimeUnit.SECONDS)).as("airlock exited").isTrue();
        } finally {
            process.destroyForcibly();
        }
        return new Result(process.exitValue(), Files.readString(err, StandardCharsets.UTF_8));
    }
}
