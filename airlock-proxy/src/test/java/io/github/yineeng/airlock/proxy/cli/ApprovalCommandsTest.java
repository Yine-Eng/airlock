package io.github.yineeng.airlock.proxy.cli;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.approval.HeldCall;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.ToolCall;
import io.github.yineeng.airlock.proxy.ConfigLoader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * {@code airlock pending}, {@code approve} and {@code reject}, run through the real command line
 * against a real {@link ApprovalDesk} on the same folder, with a scripted terminal standing in for
 * the person.
 */
class ApprovalCommandsTest {

    private static final CallFingerprint TRANSFER_5000 = CallFingerprint.of(new ToolCall("brokerage__transfer",
            Map.of("from_account", "ACC-1001", "amount", 5000)));

    @TempDir
    Path dir;

    private Path config;
    private Path approvals;
    private ApprovalDesk desk;
    private final List<String> warnings = new ArrayList<>();

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final List<String> prompts = new ArrayList<>();
    private Clock clock = Clock.systemUTC();
    private String userName = "sampson";

    @BeforeEach
    void setUp() throws IOException {
        config = Files.writeString(dir.resolve("airlock.yaml"), """
                policy: policy.yaml
                upstreams:
                  - id: brokerage
                    command: java
                approvals:
                  approval_ttl: 5m
                """);
        approvals = ConfigLoader.approvalsFor(config);
        desk = ApprovalDesk.open(approvals, ApprovalSettings.DEFAULTS, file -> List.of(), warnings::add);
    }

    // ---- pending -------------------------------------------------------------------------------

    @Test
    void pendingShowsEachWaitingCallAsAPersonReadsIt() throws IOException {
        HeldCall held = hold(TRANSFER_5000, "3f9c2a71b04e");

        int exit = run(null, "pending", "--config", config.toString());

        assertThat(exit).isZero();
        assertThat(out()).isEqualTo("airlock: 1 call is waiting for a decision\n\n" + shown(held) + "\n"
                + "Approve one with: airlock approve --config " + config + " <ref>\n"
                + "Reject one with:  airlock reject --config " + config + " <ref>\n");
        assertThat(err()).isEmpty();
    }

    @Test
    void pendingCountsSeveralCalls() throws IOException {
        hold(TRANSFER_5000, "000000000001");
        hold(transfer(7000), "000000000002");

        run(null, "pending", "--config", config.toString());

        assertThat(out()).startsWith("airlock: 2 calls are waiting for a decision\n")
                .containsSubsequence("ref:       000000000001", "ref:       000000000002");
    }

    @Test
    void pendingSaysSoWhenNothingIsWaiting() {
        assertThat(run(null, "pending", "--config", config.toString())).isZero();
        assertThat(out()).isEqualTo("airlock: no calls are waiting for a decision\n");
    }

    @Test
    void pendingReportsARequestFileItCannotTrustAndListsTheRest() throws IOException {
        hold(TRANSFER_5000, "000000000001");
        Files.writeString(approvals.resolve("requests/aaaaaaaaaaaa.json"), "{}");

        assertThat(run(null, "pending", "--config", config.toString())).isZero();

        assertThat(err()).startsWith("airlock: skipping cannot read held call "
                + approvals.resolve("requests/aaaaaaaaaaaa.json") + ":\n  - ");
        assertThat(out()).contains("ref:       000000000001");
    }

    @Test
    void pendingShowsWhichRefACallHeldAgainReplacesAndItCanBeApproved() throws IOException {
        HeldCall first = hold(TRANSFER_5000, "3f9c2a71b04e");
        // A decision that can never count (it is for another call): the desk holds the call again.
        Files.writeString(decision("3f9c2a71b04e"), new ApprovalDecision(first.ref(), transfer(1).sha256(),
                ApprovalDecision.Verdict.APPROVE, first.requestedAt(), "mallory").toJson());
        assertThat(desk.hold(TRANSFER_5000, () -> "4a4a4a4a4a4a"))
                .isEqualTo(new ApprovalDesk.Held("4a4a4a4a4a4a", true, "3f9c2a71b04e"));

        run(null, "pending", "--config", config.toString());

        assertThat(out()).contains("  ref:       4a4a4a4a4a4a\n", "\n  airlock:   " + first.instance() + "\n"
                + "  replaces:  3f9c2a71b04e (its decision can no longer count)\n  arguments:\n")
                .doesNotContain("ref:       3f9c2a71b04e");
        assertThat(run(typing("4a4a4a4a4a4a"), "approve", "--config", config.toString(), "4a4a4a4a4a4a")).isZero();
        assertThat(desk.hold(TRANSFER_5000, () -> "000000000009")).isInstanceOf(ApprovalDesk.Approved.class);
    }

    // ---- approve -------------------------------------------------------------------------------

    @Test
    void approveShowsTheCallHasThePersonTypeItsReferenceAndRecordsTheApproval() throws IOException {
        HeldCall held = hold(TRANSFER_5000, "3f9c2a71b04e");

        int exit = run(typing("3f9c2a71b04e"), "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isZero();
        assertThat(out()).isEqualTo("airlock: this call is waiting for approval:\n" + shown(held)
                + "airlock: approved 3f9c2a71b04e as \"sampson\". The agent's next call with exactly these arguments"
                + " goes through once, if it is made within 5m.\n");
        assertThat(prompts).containsExactly(
                "Type the reference 3f9c2a71b04e to approve exactly this call, or anything else to cancel: ");
        ApprovalDesk.Outcome retried = desk.hold(TRANSFER_5000, () -> "000000000009");
        assertThat(retried).isInstanceOfSatisfying(ApprovalDesk.Approved.class,
                approved -> assertThat(approved.decision().decidedBy()).isEqualTo("sampson"));
        assertThat(warnings).isEmpty();
    }

    @Test
    void approveAcceptsTheReferenceWithSpacesAroundIt() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");

        assertThat(run(typing("  3f9c2a71b04e \t"), "approve", "--config", config.toString(), "3f9c2a71b04e")).isZero();
        assertThat(decision("3f9c2a71b04e")).exists();
    }

    @ParameterizedTest(name = "typed \"{0}\"")
    @NullSource
    @ValueSource(strings = {"", "y", "yes", "3f9c2a71b04f", "3F9C2A71B04E", "3f9c2a71b04e3f9c2a71b04e"})
    void approveRecordsNothingUnlessTheReferenceIsTypedBack(String typed) throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");

        int exit = run(typing(typed), "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isEqualTo(1);
        assertThat(err()).isEqualTo("airlock: nothing was approved: the reference was not typed back\n");
        assertThat(decision("3f9c2a71b04e")).doesNotExist();
    }

    @Test
    void approveWithoutATerminalRecordsNothingAndShowsNothing() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");

        int exit = run(null, "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isEqualTo(1);
        assertThat(err()).isEqualTo("airlock: approving needs a person at an interactive terminal; nothing was approved\n");
        assertThat(out()).isEmpty();
        assertThat(decision("3f9c2a71b04e")).doesNotExist();
    }

    @Test
    void approveShowsArgumentsEscapedSoTheyCannotRewriteTheScreen() throws IOException {
        // Would erase the line above and print a harmless-looking amount over it.
        hold(CallFingerprint.of(new ToolCall("brokerage__transfer", Map.of("amount", 5000,
                "memo", "\u001b[1A\u001b[2K    \"amount\": 5,"))), "3f9c2a71b04e");

        run(typing("no"), "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(out()).doesNotContain("\u001b").contains("\"memo\": \"\\u001B[1A\\u001B[2K    \\\"amount\\\": 5,\"");
    }

    @Test
    void approveRefusesAReferenceNothingIsWaitingUnderWithoutAsking() {
        int exit = run(typing("000000000001"), "approve", "--config", config.toString(), "000000000001");

        assertThat(exit).isEqualTo(1);
        assertThat(err()).startsWith("airlock: no call is waiting under reference 000000000001: ");
        assertThat(prompts).isEmpty();
    }

    @Test
    void approveTreatsTextThatIsNotAReferenceAsBadInputAndTouchesNoFile() throws IOException {
        List<Path> before = allFiles();

        int exit = run(typing("x"), "approve", "--config", config.toString(), "../../escaped");

        assertThat(exit).isEqualTo(2);
        assertThat(err()).isEqualTo("airlock: a reference is 12 lowercase hex digits, such as 3f9c2a71b04e:"
                + " '../../escaped'\n");
        assertThat(prompts).isEmpty();
        assertThat(allFiles()).isEqualTo(before);
    }

    @Test
    void approveRefusesACallThatHasExpired() throws IOException {
        HeldCall held = hold(TRANSFER_5000, "3f9c2a71b04e");
        clock = Clock.fixed(held.expiresAt(), ZoneOffset.UTC);

        int exit = run(typing("3f9c2a71b04e"), "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isEqualTo(1);
        assertThat(err()).isEqualTo("airlock: the call 3f9c2a71b04e expired at " + held.expiresAt()
                + "; airlock no longer holds it\n");
        assertThat(prompts).isEmpty();
    }

    @Test
    void approveRefusesACallThatIsAlreadyDecided() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");
        assertThat(run(null, "reject", "--config", config.toString(), "3f9c2a71b04e")).isZero();

        int exit = run(typing("3f9c2a71b04e"), "approve", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isEqualTo(1);
        assertThat(err()).startsWith("airlock: the call 3f9c2a71b04e already has a decision: reject by sampson at ");
        assertThat(prompts).isEmpty();
    }

    // ---- who decides ---------------------------------------------------------------------------

    @Test
    void byNamesWhoDecided() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");

        run(typing("3f9c2a71b04e"), "approve", "--config", config.toString(), "--by", "Sampson Anaba", "3f9c2a71b04e");

        assertThat(ApprovalDecision.parse(Files.readString(decision("3f9c2a71b04e")), "test").decidedBy())
                .isEqualTo("Sampson Anaba");
    }

    @Test
    void aNameThatCannotBeRecordedIsBadInputCheckedBeforeAnythingIsAsked() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");

        int exit = run(typing("3f9c2a71b04e"), "approve", "--config", config.toString(), "--by",
                "x\nairlock: decision ref=forged", "3f9c2a71b04e");

        assertThat(exit).isEqualTo(2);
        assertThat(err()).startsWith("airlock: --by cannot be used as the decider's name: it must be 1 to 128 printable"
                + " characters ('x\nairlock: decision ref=forged'); give one with --by");
        assertThat(prompts).isEmpty();
        assertThat(decision("3f9c2a71b04e")).doesNotExist();
    }

    @Test
    void withoutAUserNameTheDeciderMustBeGiven() throws IOException {
        hold(TRANSFER_5000, "3f9c2a71b04e");
        userName = null;

        int exit = run(null, "reject", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isEqualTo(2);
        assertThat(err()).isEqualTo("airlock: your user name cannot be used as the decider's name: it must be 1 to"
                + " 128 printable characters ('null'); give one with --by\n");
        assertThat(decision("3f9c2a71b04e")).doesNotExist();
    }

    // ---- reject --------------------------------------------------------------------------------

    @Test
    void rejectRecordsARejectionWithoutAskingAnything() throws IOException {
        HeldCall held = hold(TRANSFER_5000, "3f9c2a71b04e");
        Terminal mustNotBeUsed = prompt -> {
            throw new AssertionError("asked: " + prompt);
        };

        int exit = run(mustNotBeUsed, "reject", "--config", config.toString(), "3f9c2a71b04e");

        assertThat(exit).isZero();
        assertThat(out()).isEqualTo("airlock: rejecting this call:\n" + shown(held)
                + "airlock: rejected 3f9c2a71b04e as \"sampson\". The agent's calls with exactly these arguments are"
                + " refused until " + held.expiresAt().truncatedTo(ChronoUnit.SECONDS) + ".\n");
        assertThat(desk.hold(TRANSFER_5000, () -> "000000000009")).isInstanceOf(ApprovalDesk.Rejected.class);
    }

    // ---- config and usage ----------------------------------------------------------------------

    @Test
    void aMissingConfigIsBadInput() {
        int exit = run(null, "pending", "--config", dir.resolve("missing.yaml").toString());

        assertThat(exit).isEqualTo(2);
        assertThat(err()).isEqualTo("airlock: invalid config: config file not found: " + dir.resolve("missing.yaml")
                + "\n");
    }

    @Test
    void aConfigAirlockHasNeverServedHasNoApprovalsFolder() throws IOException {
        Path other = Files.writeString(dir.resolve("other.yaml"), Files.readString(config));

        int exit = run(null, "pending", "--config", other.toString());

        assertThat(exit).isEqualTo(1);
        assertThat(err()).isEqualTo("airlock: there is no approvals folder at " + dir.resolve("other.approvals")
                + ": airlock creates it when it serves with this config\n");
    }

    @Test
    void approveWithoutAReferenceIsAUsageError() {
        assertThat(run(typing("x"), "approve", "--config", config.toString())).isEqualTo(2);
        assertThat(err()).contains("Missing required parameter: 'REF'");
    }

    // ---- helpers -------------------------------------------------------------------------------

    private int run(Terminal terminal, String... args) {
        var io = new CliIo(terminal, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), clock, userName);
        return AirlockCli.commandLine(io).execute(args);
    }

    /** A person who types this line, or ends the input if it is null. */
    private Terminal typing(String line) {
        return prompt -> {
            prompts.add(prompt);
            return line;
        };
    }

    private HeldCall hold(CallFingerprint call, String ref) throws IOException {
        assertThat(desk.hold(call, () -> ref)).isEqualTo(new ApprovalDesk.Held(ref, true));
        return HeldCall.parse(Files.readString(approvals.resolve("requests/" + ref + ".json")), ref);
    }

    /** The block every command prints for a held call. */
    private static String shown(HeldCall held) {
        return "  ref:       " + held.ref() + "\n"
                + "  tool:      brokerage__transfer\n"
                + "  held:      " + held.requestedAt().truncatedTo(ChronoUnit.SECONDS) + " (expires "
                + held.expiresAt().truncatedTo(ChronoUnit.SECONDS) + ")\n"
                + "  airlock:   " + held.instance() + "\n"
                + "  arguments:\n"
                + "    {\n"
                + "      \"amount\": " + held.arguments().get("amount") + ",\n"
                + "      \"from_account\": \"ACC-1001\"\n"
                + "    }\n";
    }

    private static CallFingerprint transfer(int amount) {
        return CallFingerprint.of(new ToolCall("brokerage__transfer", Map.of("from_account", "ACC-1001",
                "amount", amount)));
    }

    private Path decision(String ref) {
        return approvals.resolve("decisions/" + ref + ".json");
    }

    private List<Path> allFiles() throws IOException {
        // "../../escaped" from the requests folder would land in this directory.
        try (Stream<Path> files = Files.walk(dir)) {
            return files.sorted().toList();
        }
    }

    private String out() {
        return out.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    }

    private String err() {
        return err.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    }
}
