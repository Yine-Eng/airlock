package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.canonical.Sha256;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ConfigLoaderTest {

    @TempDir
    Path dir;

    /** Writes a config with a valid policy line, so each test only varies what it is about. */
    private Path write(String yaml) throws IOException {
        return writeRaw("policy: policy.yaml\n" + yaml);
    }

    private Path writeRaw(String yaml) throws IOException {
        return Files.writeString(dir.resolve("airlock.yaml"), yaml);
    }

    private static final String ONE_UPSTREAM = "upstreams:\n  - id: brokerage\n    command: java\n";

    @Test
    void loadsUpstreams() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    args: ["-jar", "brokerage.jar"]
                    env:
                      MODE: test
                  - id: files-2
                    command: ./fs-server
                """);

        AirlockConfig config = ConfigLoader.load(path);

        assertThat(config.upstreams()).hasSize(2);
        AirlockConfig.Upstream brokerage = config.upstreams().get(0);
        assertThat(brokerage.id()).isEqualTo("brokerage");
        assertThat(brokerage.command()).isEqualTo("java");
        assertThat(brokerage.args()).containsExactly("-jar", "brokerage.jar");
        assertThat(brokerage.env()).containsEntry("MODE", "test");
        assertThat(config.upstreams().get(1).args()).isEmpty();
    }

    @Test
    void rejectsMissingFile() {
        assertThatThrownBy(() -> ConfigLoader.load(dir.resolve("missing.yaml")))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("not found");
    }

    @Test
    void rejectsUnknownKeys() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    comand: typo
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("comand");
    }

    @Test
    void rejectsDuplicateYamlKeys() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    command: python
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("command");
    }

    @Test
    void rejectsDuplicateUpstreamIds() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: a
                  - id: brokerage
                    command: b
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path)).hasMessageContaining("duplicate upstream id");
    }

    @Test
    void rejectsIdsThatCouldCollideWithTheSeparator() throws IOException {
        for (String id : new String[] {"my_server", "Brokerage", "a.b", "1abc", ""}) {
            Path path = write("upstreams:\n  - id: '" + id + "'\n    command: java\n");

            assertThatThrownBy(() -> ConfigLoader.load(path))
                    .as("id %s", id)
                    .hasMessageContaining("invalid upstream id");
        }
    }

    @Test
    void rejectsMissingCommandAndEmptyUpstreams() throws IOException {
        Path noCommand = write("upstreams:\n  - id: brokerage\n");
        assertThatThrownBy(() -> ConfigLoader.load(noCommand)).hasMessageContaining("has no command");

        Path empty = write("upstreams: []\n");
        assertThatThrownBy(() -> ConfigLoader.load(empty)).hasMessageContaining("at least one upstream");
    }

    @Test
    void resolvesARelativePolicyPathAgainstTheConfigDirectoryNotTheWorkingDirectory() throws IOException {
        Path sub = Files.createDirectories(dir.resolve("deploy"));
        Path config = Files.writeString(sub.resolve("airlock.yaml"), "policy: rules/policy.yaml\n" + ONE_UPSTREAM);

        AirlockConfig loaded = ConfigLoader.load(config);

        // Tests run from the module directory, so a working-directory resolution would differ.
        assertThat(loaded.policyFile()).isEqualTo(sub.resolve("rules/policy.yaml").toAbsolutePath());
        assertThat(loaded.policyFile()).isNotEqualTo(Path.of("rules/policy.yaml").toAbsolutePath());
    }

    @Test
    void normalizesParentSegmentsInThePolicyPath() throws IOException {
        Path sub = Files.createDirectories(dir.resolve("deploy"));
        Path config = Files.writeString(sub.resolve("airlock.yaml"), "policy: ../shared/policy.yaml\n" + ONE_UPSTREAM);

        assertThat(ConfigLoader.load(config).policyFile())
                .isEqualTo(dir.resolve("shared/policy.yaml").toAbsolutePath().normalize());
    }

    @Test
    void keepsAnAbsolutePolicyPath() throws IOException {
        Path elsewhere = dir.resolve("elsewhere").resolve("policy.yaml").toAbsolutePath();
        Path config = writeRaw("policy: '" + elsewhere.toString().replace('\\', '/') + "'\n" + ONE_UPSTREAM);

        assertThat(ConfigLoader.load(config).policyFile()).isEqualTo(elsewhere);
    }

    @Test
    void requiresAPolicy() throws IOException {
        for (String policyLine : new String[] {"", "policy:\n", "policy: ''\n", "policy: '   '\n"}) {
            Path config = writeRaw(policyLine + ONE_UPSTREAM);

            assertThatThrownBy(() -> ConfigLoader.load(config))
                    .as("policy line %s", policyLine)
                    .isInstanceOf(ConfigLoader.ConfigException.class)
                    .hasMessageContaining("policy is required");
        }
    }

    @Test
    void rejectsAPolicyPathTheFileSystemCannotRepresent() throws IOException {
        // "\0" in a double-quoted YAML string is a NUL character, which no file system accepts.
        Path config = writeRaw("policy: \"bad\\0name.yaml\"\n" + ONE_UPSTREAM);

        assertThatThrownBy(() -> ConfigLoader.load(config))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("policy is not a valid path");
    }

    @Test
    void theLockfileSitsNextToTheConfigWithTheSameBaseName() {
        Path deploy = dir.resolve("deploy");

        assertThat(ConfigLoader.lockfileFor(deploy.resolve("airlock.yaml"))).isEqualTo(deploy.resolve("airlock.lock").toAbsolutePath());
        assertThat(ConfigLoader.lockfileFor(deploy.resolve("prod.yml"))).isEqualTo(deploy.resolve("prod.lock").toAbsolutePath());
        assertThat(ConfigLoader.lockfileFor(deploy.resolve("airlock"))).isEqualTo(deploy.resolve("airlock.lock").toAbsolutePath());
        assertThat(ConfigLoader.lockfileFor(deploy.resolve(".airlock"))).isEqualTo(deploy.resolve(".airlock.lock").toAbsolutePath());
        assertThat(ConfigLoader.lockfileFor(deploy.resolve("v1.2.yaml"))).isEqualTo(deploy.resolve("v1.2.lock").toAbsolutePath());
    }

    @Test
    void aConfigNamedLikeALockfileIsRejectedRatherThanOverwritten() {
        assertThatThrownBy(() -> ConfigLoader.lockfileFor(dir.resolve("airlock.lock")))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("must not be named *.lock");
    }

    @Test
    void theApprovalsFolderSitsNextToTheConfigWithTheSameBaseName() {
        Path deploy = dir.resolve("deploy");

        assertThat(ConfigLoader.approvalsFor(deploy.resolve("airlock.yaml")))
                .isEqualTo(deploy.resolve("airlock.approvals").toAbsolutePath());
        assertThat(ConfigLoader.approvalsFor(deploy.resolve("prod.yml")))
                .isEqualTo(deploy.resolve("prod.approvals").toAbsolutePath());
        assertThatThrownBy(() -> ConfigLoader.approvalsFor(dir.resolve("airlock.approvals")))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("must not be named *.approvals");
    }

    @Test
    void theAuditFolderSitsNextToTheConfigWithTheSameBaseName() {
        Path deploy = dir.resolve("deploy");

        assertThat(ConfigLoader.auditFor(deploy.resolve("airlock.yaml")))
                .isEqualTo(deploy.resolve("airlock.audit").toAbsolutePath());
        assertThat(ConfigLoader.auditFor(deploy.resolve("prod.yml")))
                .isEqualTo(deploy.resolve("prod.audit").toAbsolutePath());
        assertThatThrownBy(() -> ConfigLoader.auditFor(dir.resolve("airlock.audit")))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("must not be named *.audit");
    }

    // ---- the bytes the audit log fingerprints ------------------------------------------------------

    @Test
    void readGivesTheFingerprintOfExactlyTheBytesItParsed() throws IOException {
        // A byte order mark and Windows line ends: any change to the bytes changes the fingerprint.
        byte[] bytes = ("\uFEFFpolicy: policy.yaml\r\n" + ONE_UPSTREAM.replace("\n", "\r\n"))
                .getBytes(StandardCharsets.UTF_8);
        Path path = Files.write(dir.resolve("airlock.yaml"), bytes);

        ConfigLoader.Loaded loaded = ConfigLoader.read(path);

        assertThat(loaded.file().sha256()).isEqualTo(Sha256.hex(bytes));
        assertThat(loaded.file().path()).isEqualTo(path);
        assertThat(loaded.config().upstreams()).extracting(AirlockConfig.Upstream::id).containsExactly("brokerage");
    }

    @Test
    void theConfigIsParsedFromTheBytesThatWereReadNotFromTheFileAgain() throws IOException {
        // The file changes after it was read. What is parsed, and fingerprinted, is what was read.
        Path path = write(ONE_UPSTREAM);
        FileSnapshot read = FileSnapshot.read(path);
        Files.writeString(path, "policy: other.yaml\nupstreams:\n  - id: swapped\n    command: evil\n");

        ConfigLoader.Loaded loaded = ConfigLoader.parse(read);

        assertThat(loaded.config().upstreams()).extracting(AirlockConfig.Upstream::id).containsExactly("brokerage");
        assertThat(loaded.config().policyFile()).isEqualTo(dir.resolve("policy.yaml").toAbsolutePath());
        assertThat(loaded.file()).isSameAs(read);
    }

    @Test
    void aConfigThatIsNotUtf8IsRejected() throws IOException {
        Path path = Files.write(dir.resolve("airlock.yaml"),
                new byte[] {'p', 'o', 'l', 'i', 'c', 'y', ':', ' ', (byte) 0xC3, '\n'});

        assertThatThrownBy(() -> ConfigLoader.read(path)).isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessage("cannot read " + path + ": " + path + " is not valid UTF-8");
    }

    // ---- approvals -----------------------------------------------------------------------------

    @Test
    void approvalTimeLimitsDefaultTo1hAnd15mWhenNotConfigured() throws IOException {
        assertThat(ConfigLoader.load(write(ONE_UPSTREAM)).approvalSettings()).isEqualTo(ApprovalSettings.DEFAULTS);
        assertThat(ConfigLoader.load(write(ONE_UPSTREAM + "approvals: {}\n")).approvalSettings())
                .isEqualTo(ApprovalSettings.DEFAULTS);
    }

    @Test
    void readsTheApprovalTimeLimits() throws IOException {
        Path path = write(ONE_UPSTREAM + """
                approvals:
                  request_ttl: 2h
                  approval_ttl: 90m
                """);

        assertThat(ConfigLoader.load(path).approvalSettings())
                .isEqualTo(new ApprovalSettings(Duration.ofHours(2), Duration.ofMinutes(90)));
    }

    @Test
    void anApprovalTimeLimitLeftOutTakesItsDefault() throws IOException {
        assertThat(ConfigLoader.load(write(ONE_UPSTREAM + "approvals:\n  approval_ttl: 5m\n")).approvalSettings())
                .isEqualTo(new ApprovalSettings(Duration.ofHours(1), Duration.ofMinutes(5)));
        assertThat(ConfigLoader.load(write(ONE_UPSTREAM + "approvals:\n  request_ttl: 3h\n")).approvalSettings())
                .isEqualTo(new ApprovalSettings(Duration.ofHours(3), Duration.ofMinutes(15)));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
        "request_ttl: 90         | approvals.request_ttl: '90' is not a duration: use whole minutes or hours, e.g. 15m or 1h",
        "approval_ttl: 1h30m     | approvals.approval_ttl: '1h30m' is not a duration: use whole minutes or hours, e.g. 15m or 1h",
        "request_ttl: 25h        | approvals.request_ttl (25h) must be between 1m and 24h",
        "approval_ttl: 2h        | approvals.approval_ttl (2h) must not be longer than request_ttl (1h)",
        "{request_ttl: 30m, approval_ttl: 31m} | approvals.approval_ttl (31m) must not be longer than request_ttl (30m)",
    })
    void rejectsInvalidApprovalTimeLimitsSayingWhichAndWhy(String section, String message) throws IOException {
        String yaml = section.startsWith("{") ? "approvals: " + section : "approvals:\n  " + section;
        Path path = write(ONE_UPSTREAM + yaml + "\n");

        assertThatThrownBy(() -> ConfigLoader.load(path)).isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessage(message);
    }

    @Test
    void rejectsUnknownKeysInTheApprovalsSection() throws IOException {
        Path path = write(ONE_UPSTREAM + "approvals:\n  request_tll: 2h\n");

        assertThatThrownBy(() -> ConfigLoader.load(path)).isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("request_tll");
    }
}
