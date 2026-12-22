package io.github.yineeng.airlock.core.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalDecision.Verdict;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Approved;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Full;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Held;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Outcome;
import io.github.yineeng.airlock.core.approval.ApprovalDesk.Rejected;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The approval lifecycle, with both clocks under the test's control: the wall clock (what
 * decisions are dated with) and the monotonic clock (what measures how long a call has waited).
 */
class ApprovalDeskTest {

    private static final Instant START = Instant.parse("2026-12-22T10:00:00Z");
    private static final CallFingerprint TRANSFER_5000 = fingerprint("brokerage__transfer", Map.of("amount", 5000));
    private static final CallFingerprint TRANSFER_5001 = fingerprint("brokerage__transfer", Map.of("amount", 5001));

    @TempDir
    Path folder;

    private final MutableClock wall = new MutableClock(START);
    private long nanos = 1_000_000_000L;
    private final List<String> warnings = new CopyOnWriteArrayList<>();
    private final AtomicInteger refCount = new AtomicInteger();
    private ApprovalDesk desk;

    @BeforeEach
    void setUp() throws IOException {
        desk = new ApprovalDesk(folder, "a1b2c3d4e5f6", ApprovalSettings.DEFAULTS, wall, () -> nanos, warnings::add);
    }

    // ---- holding -------------------------------------------------------------------------------

    @Test
    void aCallIsHeldAndWrittenDownForAPersonToReview() throws IOException {
        Outcome outcome = hold(TRANSFER_5000);

        assertThat(outcome).isEqualTo(new Held("000000000001", true));
        HeldCall written = HeldCall.parse(Files.readString(request("000000000001")), "test");
        assertThat(written).isEqualTo(new HeldCall("000000000001", "a1b2c3d4e5f6", TRANSFER_5000.canonicalJson(),
                TRANSFER_5000.sha256(), START, START.plus(Duration.ofHours(1))));
    }

    @Test
    void theSameCallAgainKeepsItsRefInsteadOfOpeningAnotherRequest() throws IOException {
        hold(TRANSFER_5000);
        wall.advance(Duration.ofMinutes(10));
        nanos += Duration.ofMinutes(10).toNanos();

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));
        assertThat(refCount).hasValue(1);
        assertThat(requestFiles()).containsExactly("000000000001.json");
    }

    @Test
    void differentArgumentsAreADifferentCallWithItsOwnRequest() throws IOException {
        hold(TRANSFER_5000);

        assertThat(hold(TRANSFER_5001)).isEqualTo(new Held("000000000002", true));
        assertThat(requestFiles()).containsExactly("000000000001.json", "000000000002.json");
    }

    // ---- approving -----------------------------------------------------------------------------

    @Test
    void anApprovedCallGoesThroughOnceAndIsThenHeldAnew() throws IOException {
        hold(TRANSFER_5000);
        wall.advance(Duration.ofMinutes(2));
        ApprovalDecision approval = decide("000000000001", Verdict.APPROVE);

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Approved("000000000001", approval));
        assertThat(request("000000000001")).doesNotExist();

        // Used up: the same call again is a new request that needs a new approval.
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000002", true));
        assertThat(warnings).isEmpty();
    }

    @Test
    void anApprovalLetsThroughOnlyTheExactCallItWasGivenFor() throws IOException {
        hold(TRANSFER_5000);
        // A decision under the right ref but for other arguments, as if made from a different call.
        HeldCall other = HeldCall.of("000000000001", "a1b2c3d4e5f6", TRANSFER_5001, START, Duration.ofHours(1));
        write("000000000001", ApprovalDecision.on(other, Verdict.APPROVE, "sampson", wall.instant()));

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));
        assertThat(warnings).containsExactly("ignoring the decision for ref 000000000001: it is for a different call"
                + " than the one held (was " + request("000000000001") + " changed?)");
    }

    @Test
    void aRequestFileAlteredToShowAnotherCallCannotGetTheRealCallApproved() throws IOException {
        hold(TRANSFER_5000);
        // Something rewrites the request to show a harmless call, fingerprint and all...
        HeldCall shown = HeldCall.of("000000000001", "a1b2c3d4e5f6", TRANSFER_5001, START, Duration.ofHours(1));
        Files.writeString(request("000000000001"), shown.toJson());
        // ...and a person approves what they were shown.
        HeldCall read = HeldCall.parse(Files.readString(request("000000000001")), "test");
        write("000000000001", ApprovalDecision.on(read, Verdict.APPROVE, "sampson", wall.instant()));

        assertThat(hold(TRANSFER_5000)).isInstanceOf(Held.class);
        assertThat(warnings).singleElement().asString().contains("it is for a different call than the one held");
    }

    @Test
    void aDecisionFileThatNamesAnotherRefIsIgnored() throws IOException {
        hold(TRANSFER_5000);
        ApprovalDecision forOtherRef = new ApprovalDecision("00000000000f", TRANSFER_5000.sha256(), Verdict.APPROVE,
                wall.instant(), "sampson");
        write("000000000001", forOtherRef);

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));
        assertThat(warnings).singleElement().asString().endsWith("it names ref 00000000000f");
    }

    @Test
    void anUnreadableDecisionIsReportedAndApprovesNothing() throws IOException {
        hold(TRANSFER_5000);
        Files.writeString(decision("000000000001"), "{\"verdict\": \"approve\"");

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));
        assertThat(warnings).singleElement().asString()
                .startsWith("ignoring cannot read decision " + decision("000000000001") + ":");
    }

    // ---- rejecting -----------------------------------------------------------------------------

    @Test
    void aRejectedCallIsRefusedUntilItsRequestExpiresThenHeldAnew() throws IOException {
        hold(TRANSFER_5000);
        ApprovalDecision rejection = decide("000000000001", Verdict.REJECT);

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Rejected("000000000001", rejection));
        nanos += Duration.ofMinutes(59).toNanos();
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Rejected("000000000001", rejection));

        nanos += Duration.ofMinutes(1).toNanos();
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000002", true));
        assertThat(request("000000000001")).doesNotExist();
    }

    // ---- time ----------------------------------------------------------------------------------

    @Test
    void howLongACallWaitsIsMeasuredOnTheMonotonicClockNotTheSystemTime() throws IOException {
        hold(TRANSFER_5000);

        // Turning the system time forward does not expire the request...
        wall.advance(Duration.ofHours(5));
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));

        // ...and turning it back does not keep it alive: only real elapsed time counts.
        wall.set(START.minus(Duration.ofHours(5)));
        nanos += Duration.ofHours(1).toNanos();
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000002", true));
    }

    @Test
    void anApprovalMustBeUsedWithinFifteenMinutes() throws IOException {
        hold(TRANSFER_5000);
        decide("000000000001", Verdict.APPROVE);
        wall.advance(Duration.ofMinutes(15));

        assertThat(hold(TRANSFER_5000)).isEqualTo(new Held("000000000001", false));
        assertThat(warnings).containsExactly("the approval for ref 000000000001 expired at 2026-12-22T10:15:00Z;"
                + " the call is still held and can be approved again");

        // Approving again works: the call was still waiting.
        ApprovalDecision again = decide("000000000001", Verdict.APPROVE);
        assertThat(hold(TRANSFER_5000)).isEqualTo(new Approved("000000000001", again));
    }

    @Test
    void anApprovalJustInsideItsLifetimeStillCounts() throws IOException {
        hold(TRANSFER_5000);
        decide("000000000001", Verdict.APPROVE);
        wall.advance(Duration.ofMinutes(15).minusSeconds(1));

        assertThat(hold(TRANSFER_5000)).isInstanceOf(Approved.class);
    }

    @Test
    void anApprovalDatedBeforeTheCallWasHeldIsIgnored() throws IOException {
        // A decision saved from an earlier call cannot be replayed for this one.
        hold(TRANSFER_5000);
        write("000000000001", new ApprovalDecision("000000000001", TRANSFER_5000.sha256(), Verdict.APPROVE,
                START.minusSeconds(1), "sampson"));

        assertThat(hold(TRANSFER_5000)).isInstanceOf(Held.class);
        assertThat(warnings).containsExactly("ignoring the approval for ref 000000000001: it is dated before the call was held");
    }

    @Test
    void anApprovalDatedInTheFutureIsIgnored() throws IOException {
        hold(TRANSFER_5000);
        write("000000000001", new ApprovalDecision("000000000001", TRANSFER_5000.sha256(), Verdict.APPROVE,
                START.plus(Duration.ofHours(2)), "sampson"));

        assertThat(hold(TRANSFER_5000)).isInstanceOf(Held.class);
        assertThat(warnings).containsExactly("ignoring the approval for ref 000000000001: it is dated in the future");
    }

    // ---- limits and failures -------------------------------------------------------------------

    @Test
    void aCallWhoseRequestCannotBeWrittenIsNotHeld() throws IOException {
        Path requests = folder.resolve("requests");
        Files.delete(requests);
        Files.writeString(requests, "not a folder");

        assertThatThrownBy(() -> hold(TRANSFER_5000)).isInstanceOf(IOException.class);

        Files.delete(requests);
        Files.createDirectory(requests);
        assertThat(hold(TRANSFER_5000)).as("the failed call was not remembered").isEqualTo(new Held("000000000002", true));
    }

    @Test
    void whenTooManyCallsAreWaitingNewOnesAreRefusedUntilSomeExpire() throws IOException {
        for (int i = 0; i < ApprovalDesk.MAX_HELD; i++) {
            assertThat(hold(fingerprint("t", Map.of("n", i)))).isInstanceOf(Held.class);
        }

        assertThat(hold(fingerprint("t", Map.of("n", -1)))).isEqualTo(new Full());
        assertThat(hold(fingerprint("t", Map.of("n", 0)))).as("calls already waiting still wait")
                .isEqualTo(new Held("000000000001", false));

        nanos += Duration.ofHours(1).toNanos();
        assertThat(hold(fingerprint("t", Map.of("n", -1)))).isInstanceOf(Held.class);
        assertThat(requestFiles()).hasSize(1);
    }

    @Test
    void refsThatCouldNotBeFileNamesAreRefused() throws IOException {
        // A desk one folder down, so that the file a path escape would create lands inside this
        // test's own folder: approvals/requests/../../escaped.json is <folder>/escaped.json.
        ApprovalDesk inner = new ApprovalDesk(folder.resolve("approvals"), "a1b2c3d4e5f6", ApprovalSettings.DEFAULTS,
                wall, () -> nanos, warnings::add);

        assertThatThrownBy(() -> inner.hold(TRANSFER_5000, () -> "../../escaped"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a ref must be 12 lowercase hex digits: ../../escaped");
        assertThat(folder.resolve("escaped.json")).doesNotExist();
        assertThat(folder.resolve("approvals/requests")).isEmptyDirectory();
    }

    @Test
    void anApprovalIsUsedOnceEvenWhenTheSameCallArrivesManyTimesAtOnce() throws Exception {
        hold(TRANSFER_5000);
        decide("000000000001", Verdict.APPROVE);
        int callers = 16;
        CountDownLatch go = new CountDownLatch(1);
        List<Callable<Outcome>> tasks = new ArrayList<>();
        for (int i = 0; i < callers; i++) {
            tasks.add(() -> {
                go.await();
                return hold(TRANSFER_5000);
            });
        }
        ExecutorService pool = Executors.newFixedThreadPool(callers);
        try {
            List<Future<Outcome>> futures = new ArrayList<>();
            for (Callable<Outcome> task : tasks) {
                futures.add(pool.submit(task));
            }
            go.countDown();
            List<Outcome> outcomes = new ArrayList<>();
            for (Future<Outcome> f : futures) {
                outcomes.add(f.get());
            }
            assertThat(outcomes).filteredOn(o -> o instanceof Approved).hasSize(1);
            assertThat(outcomes).filteredOn(o -> o instanceof Held h && h.isNew()).hasSize(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void theProductionDeskHasARandomInstanceIdAndCreatesItsFolders() throws IOException {
        ApprovalDesk one = ApprovalDesk.open(folder.resolve("a"), ApprovalSettings.DEFAULTS, warnings::add);
        ApprovalDesk two = ApprovalDesk.open(folder.resolve("a"), ApprovalSettings.DEFAULTS, warnings::add);

        assertThat(one.instance()).matches("[0-9a-f]{12}").isNotEqualTo(two.instance());
        assertThat(folder.resolve("a/requests")).isDirectory();
        assertThat(one.decisionsFolder()).isEqualTo(folder.resolve("a/decisions")).isDirectory();
        assertThat(one.decisionsWritable()).isTrue();
    }

    // ---- helpers -------------------------------------------------------------------------------

    private Outcome hold(CallFingerprint fingerprint) throws IOException {
        Supplier<String> refs = () -> "%012x".formatted(refCount.incrementAndGet());
        return desk.hold(fingerprint, refs);
    }

    /** Decides on a held call as a person would: from the request file, at the current time. */
    private ApprovalDecision decide(String ref, Verdict verdict) throws IOException {
        HeldCall read = HeldCall.parse(Files.readString(request(ref)), "test");
        ApprovalDecision decision = ApprovalDecision.on(read, verdict, "sampson", wall.instant());
        write(ref, decision);
        return decision;
    }

    private void write(String ref, ApprovalDecision decision) throws IOException {
        Files.writeString(decision(ref), decision.toJson());
    }

    private Path request(String ref) {
        return folder.resolve("requests").resolve(ref + ".json");
    }

    private Path decision(String ref) {
        return folder.resolve("decisions").resolve(ref + ".json");
    }

    private List<String> requestFiles() throws IOException {
        try (var files = Files.list(folder.resolve("requests"))) {
            return files.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    private static CallFingerprint fingerprint(String tool, Map<String, Object> arguments) {
        return CallFingerprint.of(new ToolCall(tool, arguments));
    }

    /** A wall clock the test sets by hand. */
    private static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        void set(Instant instant) {
            now = instant;
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }
}
