package io.github.yineeng.airlock.core.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalDecision.Verdict;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Approved;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Held;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Rejected;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The person's side of the approvals folder, against a real {@link ApprovalDesk} on the same
 * folder: what a person is shown is what the desk holds, and what a person decides is what the
 * desk acts on.
 */
class ApprovalFolderTest {

    private static final Instant START = Instant.parse("2026-12-22T10:00:00Z");
    private static final CallFingerprint TRANSFER_5000 = fingerprint(Map.of("amount", 5000));
    private static final CallFingerprint TRANSFER_7000 = fingerprint(Map.of("amount", 7000));
    private static final CallFingerprint TRANSFER_9000 = fingerprint(Map.of("amount", 9000));

    @TempDir
    Path folder;

    private final MutableClock wall = new MutableClock(START);
    private long nanos = 1_000_000_000L;
    private final List<String> warnings = new ArrayList<>();
    private ApprovalDesk desk;
    private ApprovalFolder approvals;

    @BeforeEach
    void setUp() throws IOException {
        desk = desk("a1b2c3d4e5f6");
        approvals = new ApprovalFolder(folder, wall);
    }

    // ---- listing -------------------------------------------------------------------------------

    @Test
    void listsTheWaitingCallsOfEveryAirlockProcessOldestFirst() throws IOException {
        ApprovalDesk other = desk("0f0f0f0f0f0f");
        hold(desk, TRANSFER_5000, "bbbbbbbbbbbb");
        wall.advance(Duration.ofMinutes(1));
        hold(other, TRANSFER_7000, "aaaaaaaaaaaa");

        ApprovalFolder.Listing listing = approvals.pending();

        assertThat(listing.waiting()).extracting(HeldCall::ref, HeldCall::instance, HeldCall::sha256).containsExactly(
                org.assertj.core.groups.Tuple.tuple("bbbbbbbbbbbb", "a1b2c3d4e5f6", TRANSFER_5000.sha256()),
                org.assertj.core.groups.Tuple.tuple("aaaaaaaaaaaa", "0f0f0f0f0f0f", TRANSFER_7000.sha256()));
        assertThat(listing.problems()).isEmpty();
    }

    @Test
    void leavesOutCallsThatExpiredOrAlreadyHaveADecision() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        wall.advance(Duration.ofMinutes(30));
        hold(desk, TRANSFER_7000, "000000000002");
        hold(desk, TRANSFER_9000, "000000000003");
        approvals.decide(approvals.waiting("000000000003"), Verdict.REJECT, "sampson");

        wall.set(START.plus(Duration.ofHours(1)).minusSeconds(1));
        assertThat(refs(approvals.pending())).containsExactly("000000000001", "000000000002");

        wall.set(START.plus(Duration.ofHours(1))); // the first call's expiry: no longer waiting
        assertThat(refs(approvals.pending())).containsExactly("000000000002");
    }

    @Test
    void reportsRequestFilesItCannotTrustAndListsTheRest() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        Path requests = folder.resolve("requests");
        Files.writeString(requests.resolve("aaaaaaaaaaaa.json"), "not json");
        Files.copy(requests.resolve("000000000001.json"), requests.resolve("bbbbbbbbbbbb.json"));
        // Not request files at all: left alone, not reported.
        Files.writeString(requests.resolve("notes.json"), "x");
        Files.writeString(requests.resolve(".000000000009.json.1234.tmp"), "x");

        ApprovalFolder.Listing listing = approvals.pending();

        assertThat(refs(listing)).containsExactly("000000000001");
        assertThat(listing.problems()).hasSize(2).anySatisfy(p -> assertThat(p)
                .startsWith("cannot read held call " + requests.resolve("aaaaaaaaaaaa.json") + ":")
                .contains("not valid JSON"))
                .anySatisfy(p -> assertThat(p).isEqualTo("cannot read held call "
                        + requests.resolve("bbbbbbbbbbbb.json") + ": it names ref 000000000001"));
    }

    @Test
    void refusesWhenThereIsNoApprovalsFolder() {
        ApprovalFolder nowhere = new ApprovalFolder(folder.resolve("nowhere"), wall);

        assertThatThrownBy(nowhere::pending).isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessage("there is no approvals folder at " + folder.resolve("nowhere")
                        + ": airlock creates it when it serves with this config");
        assertThatThrownBy(() -> nowhere.waiting("000000000001")).isInstanceOf(ApprovalFolder.Refusal.class);
    }

    // ---- finding one call ----------------------------------------------------------------------

    @Test
    void findsAWaitingCallExactlyAsTheDeskHoldsIt() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");

        assertThat(approvals.waiting("000000000001")).isEqualTo(new HeldCall("000000000001", "a1b2c3d4e5f6",
                TRANSFER_5000.canonicalJson(), TRANSFER_5000.sha256(), START, START.plus(Duration.ofHours(1))));
    }

    @Test
    void textThatIsNotAReferenceIsRefusedBeforeAnyFileIsTouched() {
        // Checked before the folder is even looked for, so "../" can never reach a path.
        ApprovalFolder nowhere = new ApprovalFolder(folder.resolve("nowhere"), wall);
        for (String notARef : new String[] {"../../../etc/x", "00000000000A", "00000000001", "0000000000001", ""}) {
            assertThatThrownBy(() -> nowhere.waiting(notARef)).as(notARef)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a reference is 12 lowercase hex digits, such as 3f9c2a71b04e: '" + notARef + "'");
        }
        assertThatThrownBy(() -> nowhere.waiting(null)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> approvals.decisionFile("../escaped")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void refusesAReferenceNothingIsWaitingUnder() {
        assertThatThrownBy(() -> approvals.waiting("000000000001")).isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessage("no call is waiting under reference 000000000001: it may have been used or have expired,"
                        + " or be in another approvals folder");
    }

    @Test
    void refusesARequestFileThatWasEdited() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        Path file = folder.resolve("requests/000000000001.json");
        Files.writeString(file, Files.readString(file).replace("5000", "50"));

        assertThatThrownBy(() -> approvals.waiting("000000000001")).isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessageContaining("sha256: is not the fingerprint of the call (was the file edited?)");
    }

    @Test
    void approvingARequestFileRewrittenToShowAnotherCallDoesNotApproveTheRealOne() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        // Rewritten with a matching fingerprint, so the file itself checks out: the person sees 50.
        Path file = folder.resolve("requests/000000000001.json");
        CallFingerprint shown = fingerprint(Map.of("amount", 50));
        HeldCall real = HeldCall.parse(Files.readString(file), "test");
        Files.writeString(file, new HeldCall(real.ref(), real.instance(), shown.canonicalJson(), shown.sha256(),
                real.requestedAt(), real.expiresAt()).toJson());

        approvals.decide(approvals.waiting("000000000001"), Verdict.APPROVE, "sampson");

        // The approval is for what was shown, so it cannot count; the real call is held again.
        assertThat(desk.hold(TRANSFER_5000, () -> "000000000002"))
                .isEqualTo(new Held("000000000002", true, "000000000001"));
        assertThat(warnings).singleElement().asString().contains("its decision is for a different call than the one held");
    }

    @Test
    void refusesACallFromTheMomentItExpires() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");

        wall.set(START.plus(Duration.ofHours(1)).minusSeconds(1));
        assertThat(approvals.waiting("000000000001").ref()).isEqualTo("000000000001");

        wall.set(START.plus(Duration.ofHours(1)));
        assertThatThrownBy(() -> approvals.waiting("000000000001")).isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessage("the call 000000000001 expired at 2026-12-22T11:00:00Z; airlock no longer holds it");
    }

    @Test
    void refusesACallThatAlreadyHasADecisionAndSaysWhatItIs() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        wall.advance(Duration.ofMinutes(2));
        approvals.decide(approvals.waiting("000000000001"), Verdict.APPROVE, "sampson");

        assertThatThrownBy(() -> approvals.waiting("000000000001")).isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessage("the call 000000000001 already has a decision: approve by sampson at 2026-12-22T10:02:00Z");
    }

    // ---- deciding ------------------------------------------------------------------------------

    @Test
    void anApprovalWrittenHereLetsTheHeldCallThroughOnce() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        wall.advance(Duration.ofMinutes(3));

        ApprovalDecision decision = approvals.decide(approvals.waiting("000000000001"), Verdict.APPROVE, "sampson");

        assertThat(decision).isEqualTo(new ApprovalDecision("000000000001", TRANSFER_5000.sha256(), Verdict.APPROVE,
                START.plus(Duration.ofMinutes(3)), "sampson"));
        assertThat(ApprovalDecision.parse(Files.readString(approvals.decisionFile("000000000001")), "test"))
                .isEqualTo(decision);
        assertThat(desk.hold(TRANSFER_5000, () -> "000000000002")).isEqualTo(new Approved("000000000001", decision));
        assertThat(warnings).isEmpty();
    }

    @Test
    void aRejectionWrittenHereRefusesTheHeldCall() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");

        ApprovalDecision decision = approvals.decide(approvals.waiting("000000000001"), Verdict.REJECT, "sampson");

        assertThat(desk.hold(TRANSFER_5000, () -> "000000000002")).isEqualTo(new Rejected("000000000001", decision));
    }

    @Test
    void aDecisionIsTiedToTheCallShownNotToTheFingerprintWrittenNextToIt() throws IOException {
        // A HeldCall whose sha256 field disagrees with its call can only be made in code, not
        // parsed from a file; the decision must still follow the call text.
        hold(desk, TRANSFER_5000, "000000000001");
        HeldCall shown = approvals.waiting("000000000001");
        HeldCall mislabelled = new HeldCall(shown.ref(), shown.instance(), shown.call(), TRANSFER_7000.sha256(),
                shown.requestedAt(), shown.expiresAt());

        ApprovalDecision decision = approvals.decide(mislabelled, Verdict.APPROVE, "sampson");

        assertThat(decision.sha256()).isEqualTo(Sha256.hex(shown.call())).isEqualTo(TRANSFER_5000.sha256());
    }

    @Test
    void neverReplacesADecisionAndLeavesNoTemporaryFiles() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        HeldCall call = approvals.waiting("000000000001");
        approvals.decide(call, Verdict.REJECT, "first");
        String first = Files.readString(approvals.decisionFile("000000000001"));

        assertThatThrownBy(() -> approvals.decide(call, Verdict.APPROVE, "second"))
                .isInstanceOf(ApprovalFolder.Refusal.class)
                .hasMessageStartingWith("the call 000000000001 already has a decision: reject by first at ");
        assertThat(Files.readString(approvals.decisionFile("000000000001"))).isEqualTo(first);
        try (Stream<Path> files = Files.list(folder.resolve("decisions"))) {
            assertThat(files.map(p -> p.getFileName().toString())).containsExactly("000000000001.json");
        }
    }

    @Test
    void refusesNamesThatAreEmptyTooLongOrSpanLines() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        HeldCall call = approvals.waiting("000000000001");

        for (String bad : new String[] {"", "a".repeat(129), "sampson\nairlock: decision ref=forged", "tab\there",
            null}) {
            assertThatThrownBy(() -> approvals.decide(call, Verdict.APPROVE, bad)).as(String.valueOf(bad))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageStartingWith("a decision's name must be 1 to 128 printable characters");
        }
        assertThat(approvals.decisionFile("000000000001")).doesNotExist();

        assertThat(approvals.decide(call, Verdict.APPROVE, "S".repeat(128)).decidedBy()).hasSize(128);
    }

    // ---- an approval that does not count -------------------------------------------------------

    @Test
    void anApprovalThatExpiredUnusedCanBeRenewedAndTheRenewalWorksOnce() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        approvals.decide(approvals.waiting("000000000001"), Verdict.APPROVE, "sampson");
        passes(Duration.ofMinutes(15)); // approval_ttl: the agent did not come back in time

        assertThat(desk.hold(TRANSFER_5000, () -> "000000000002")).isInstanceOf(Held.class);
        String renewed = renewable(TRANSFER_5000);
        assertThat(approvals.waiting(renewed).replaces()).isEqualTo("000000000001");
        approvals.decide(approvals.waiting(renewed), Verdict.APPROVE, "sampson");

        assertThat(desk.hold(TRANSFER_5000, () -> "000000000003")).isInstanceOf(Approved.class)
                .extracting(outcome -> ((Approved) outcome).ref()).isEqualTo(renewed);
        assertThat(desk.hold(TRANSFER_5000, () -> "000000000004")).isEqualTo(new Held("000000000004", true));
    }

    @Test
    void aCallWhoseDecisionWasIgnoredCanStillBeDecidedProperly() throws IOException {
        hold(desk, TRANSFER_5000, "000000000001");
        // A decision for a different call: the desk ignores it, as it should.
        CallFingerprint other = TRANSFER_7000;
        HeldCall real = approvals.waiting("000000000001");
        Files.writeString(approvals.decisionFile("000000000001"),
                new ApprovalDecision(real.ref(), other.sha256(), Verdict.APPROVE, START, "mallory").toJson());

        assertThat(desk.hold(TRANSFER_5000, () -> "000000000002")).isInstanceOf(Held.class);
        String again = renewable(TRANSFER_5000);
        approvals.decide(approvals.waiting(again), Verdict.APPROVE, "sampson");

        assertThat(desk.hold(TRANSFER_5000, () -> "000000000003")).isInstanceOf(Approved.class);
    }

    // ---- helpers -------------------------------------------------------------------------------

    /** Both clocks move on together. */
    private void passes(Duration d) {
        wall.advance(d);
        nanos += d.toNanos();
    }

    /** The ref a person finds the held call under with 'airlock pending'. */
    private String renewable(CallFingerprint call) throws IOException {
        List<HeldCall> waiting = approvals.pending().waiting();
        assertThat(waiting).as("airlock pending lists the call").extracting(HeldCall::sha256)
                .containsExactly(call.sha256());
        return waiting.get(0).ref();
    }

    private ApprovalDesk desk(String instance) throws IOException {
        return new ApprovalDesk(folder, instance, ApprovalSettings.DEFAULTS, wall, () -> nanos, file -> List.of(), warnings::add);
    }

    private static void hold(ApprovalDesk desk, CallFingerprint call, String ref) throws IOException {
        assertThat(desk.hold(call, () -> ref)).isEqualTo(new Held(ref, true));
    }

    private static List<String> refs(ApprovalFolder.Listing listing) {
        return listing.waiting().stream().map(HeldCall::ref).toList();
    }

    private static CallFingerprint fingerprint(Map<String, Object> arguments) {
        return CallFingerprint.of(new ToolCall("brokerage__transfer", arguments));
    }
}
