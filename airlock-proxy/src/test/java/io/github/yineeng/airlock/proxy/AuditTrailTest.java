package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.audit.AuditRecord;
import io.github.yineeng.airlock.core.audit.AuditReport;
import io.github.yineeng.airlock.core.audit.AuditVerifier;
import io.github.yineeng.airlock.core.audit.SmallDisk;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.PolicyEngine;
import io.github.yineeng.airlock.core.policy.PolicyLoader;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The real proxy ({@link AirlockProxy#handle}) writing the real audit log through {@link AuditTrail},
 * in-process, so the disk can fill up or the log can vanish at exact moments. Only the upstream is
 * replaced, by a recorder: what it never receives was never forwarded.
 */
class AuditTrailTest {

    private static final String POLICY = """
            version: 1
            rules:
              - id: transfers
                tool: brokerage__transfer
                decision: allow
            """;

    private static final McpSchema.Tool TRANSFER = McpSchema.Tool.builder("transfer", Map.of("type", "object"))
            .description("Move cash").build();

    @TempDir
    Path dir;

    private Path folder;
    private Path logFile;
    private ApprovalDesk approvals;
    private Guardrails guardrails;
    private Start start;
    private final SmallDisk disk = new SmallDisk();
    private final List<String> stderr = new CopyOnWriteArrayList<>();

    /** The arguments of every call the upstream received. */
    private final List<Map<String, Object>> forwarded = new CopyOnWriteArrayList<>();
    /** What the upstream does with a call; by default it answers "done". */
    private Upstream upstream = arguments -> done();

    @FunctionalInterface
    private interface Upstream {
        CallToolResult call(Map<String, Object> arguments) throws Exception;
    }

    @BeforeEach
    void setUp() throws IOException {
        folder = dir.resolve("airlock.audit");
        logFile = folder.resolve(AuditLog.FILE_NAME);
        approvals = ApprovalDesk.open(dir.resolve("airlock.approvals"), ApprovalSettings.DEFAULTS, file -> List.of(), w -> { });
        Path policyFile = Files.writeString(dir.resolve("policy.yaml"), POLICY);
        Path lockfileFile = Files.writeString(dir.resolve("airlock.lock"), "{}");
        guardrails = new Guardrails(policyFile, Sha256.hex(Files.readAllBytes(policyFile)),
                PolicyLoader.load(policyFile), lockfileFile, "b".repeat(64), lockfile());
        Path config = Files.writeString(dir.resolve("airlock.yaml"), "policy: policy.yaml\n");
        // What the permission checks found, not what this test's folders allow: decisions/ here is writable.
        start = AuditTrail.startRecord(FileSnapshot.read(config), guardrails, approvals,
                new WritableByAirlock(EnumSet.of(Guardrail.CONFIG), false));
    }

    // ---- starting ---------------------------------------------------------------------------------

    @Test
    void theStartRecordNamesTheFilesInForceByTheirBytesAndHowApprovalsWork() throws Exception {
        AuditTrail trail = trail(Duration.ofSeconds(2));
        trail.start();

        Start written = (Start) records().get(0).event();
        assertThat(written).isEqualTo(start);
        assertThat(written.airlockVersion()).isEqualTo(AirlockProxy.VERSION);
        assertThat(written.config()).isEqualTo(dir.resolve("airlock.yaml").toAbsolutePath().toString());
        assertThat(written.configSha256()).isEqualTo(Sha256.hex(Files.readAllBytes(dir.resolve("airlock.yaml"))));
        assertThat(written.policySha256()).isEqualTo(guardrails.policySha256());
        assertThat(written.guardrailsWritable()).containsExactly(Guardrail.CONFIG);
        assertThat(written.decisionsWritable()).isFalse();
        assertThat(written.requestTtlSeconds()).isEqualTo(ApprovalSettings.DEFAULTS.requestTtl().toSeconds());
        assertThat(records().get(0).instance()).isEqualTo(approvals.instance());
        // The head after the start record, so there is an anchor even if airlock is killed later.
        assertThat(stderr).contains(AuditSink.startupLine(guardrails, approvals, false), "airlock: audit log " + logFile
                + " starts this run at 1:" + records().get(0).hash());
    }

    @Test
    void anAuditLogThatCannotBeOpenedStopsAirlockBeforeItServes() throws IOException {
        // The audit folder's place is taken by a file, so the folder cannot be made.
        Files.writeString(folder, "not a folder");
        AuditTrail trail = trail(Duration.ofSeconds(2));

        assertThatThrownBy(trail::start).isInstanceOf(AuditSink.NotRecorded.class)
                .hasMessageContaining("could not create the audit folder " + folder);
        // Nothing was opened, so no call can be recorded, and none is forwarded.
        CallToolResult result = proxy(trail).handle(transfer(1));
        assertThat(text(result)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000001"));
        assertThat(forwarded).isEmpty();
    }

    // ---- a decision that cannot be written ---------------------------------------------------------

    @Test
    void aFullDiskRefusesOnlyTheCallWhoseDecisionDidNotFitAndTheLogStaysWhole() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);
        assertThat(proxy.handle(transfer(1))).isSameAs(lastAnswer);

        disk.setFree(30); // the decision record fits part way, then the disk is full
        CallToolResult refused = proxy.handle(transfer(2));

        assertThat(refused.isError()).isTrue();
        assertThat(text(refused)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000002"));
        assertThat(forwarded).extracting(a -> a.get("amount")).containsExactly(1);
        assertThat(stderr).anyMatch(line -> line.startsWith("airlock: decision ref=000000000002 ")
                && line.endsWith(" record=none"));
        assertThat(stderr).contains("airlock: refused the call 000000000002 because its decision was not recorded: "
                + "writing to the audit log " + logFile + " failed: IOException: No space left on device"
                + " (the part written was removed, so the log is as it was)");

        // Space is freed: the very next call is recorded and made. Nothing of the refused call is in the log.
        disk.setFree(Long.MAX_VALUE);
        assertThat(proxy.handle(transfer(3))).isSameAs(lastAnswer);
        assertThat(forwarded).extracting(a -> a.get("amount")).containsExactly(1, 3);
        assertThat(refs()).doesNotContain("000000000002");
        assertThat(verify().outcome()).isEqualTo(AuditReport.Outcome.INTACT);
        assertThat(stderr).noneMatch(line -> line.contains("refuses every call"));
    }

    @Test
    void aLogDeletedWhileRunningRefusesEveryCallUntilAirlockRestarts() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);
        proxy.handle(transfer(1));
        byte[] before = Files.readAllBytes(logFile);

        Files.delete(logFile);
        CallToolResult first = proxy.handle(transfer(2));
        // Even with the log put back exactly as it was, this airlock does not trust it again.
        Files.write(logFile, before);
        CallToolResult second = proxy.handle(transfer(3));

        assertThat(text(first)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000002"));
        assertThat(text(second)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000003"));
        assertThat(forwarded).extracting(a -> a.get("amount")).containsExactly(1);
        assertThat(stderr).filteredOn(line -> line.contains("refuses every call until it is restarted"))
                .containsExactly("airlock: the audit log can no longer be written, so airlock refuses every call"
                        + " until it is restarted: the audit log " + logFile + " is gone: it was deleted or moved"
                        + " after this airlock wrote to it, and airlock does not begin a new log while it runs");

        // A restarted airlock, a new process with a new instance id, goes on from the log as it is
        // now, and serves again.
        AuditTrail restarted = new AuditTrail(folder, "0123456789ab", start,
                AuditSink.startupLine(guardrails, approvals, false), disk::open, Duration.ofSeconds(2), stderr::add);
        restarted.start();
        assertThat(proxy(restarted).handle(transfer(4))).isSameAs(lastAnswer);
        assertThat(forwarded).extracting(a -> a.get("amount")).containsExactly(1, 4);
        assertThat(verify().outcome()).isEqualTo(AuditReport.Outcome.INTACT);
    }

    // ---- a result that cannot be written -----------------------------------------------------------

    @Test
    void aResultThatDoesNotFitStillGoesBackToTheAgentAndTheNextCallIsServed() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);
        upstream = arguments -> {
            disk.setFree(10); // the disk fills up while the call runs
            return done();
        };

        CallToolResult result = proxy.handle(transfer(1));

        assertThat(result).isSameAs(lastAnswer);
        assertThat(stderr).anyMatch(line -> line.matches(
                "airlock: result ref=000000000001 tool=brokerage__transfer outcome=ok latencyMs=\\d+ record=none"));
        assertThat(stderr).anyMatch(line -> line.startsWith("airlock: the result of the call 000000000001 was not"
                + " recorded (writing to the audit log ") && line.endsWith("; the call ran, and its result went back"
                + " to the agent"));

        disk.setFree(Long.MAX_VALUE);
        upstream = arguments -> done();
        assertThat(proxy.handle(transfer(2))).isSameAs(lastAnswer);
        assertThat(forwarded).hasSize(2);
        // The first call is a forwarded decision with no result: a note, not damage.
        AuditReport report = verify();
        assertThat(report.outcome()).isEqualTo(AuditReport.Outcome.INTACT);
        assertThat(report.notes()).anyMatch(note -> note.contains("(ref 000000000001, tool brokerage__transfer)"));
    }

    @Test
    void aResultAfterTheLogBrokeStillGoesBackToTheAgentButTheNextCallIsRefused() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);
        upstream = arguments -> {
            Files.delete(logFile);
            return done();
        };

        assertThat(proxy.handle(transfer(1))).isSameAs(lastAnswer);
        upstream = arguments -> done();
        CallToolResult next = proxy.handle(transfer(2));

        assertThat(text(next)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000002"));
        assertThat(forwarded).hasSize(1);
        assertThat(stderr).filteredOn(line -> line.contains("refuses every call until it is restarted")).hasSize(1);
    }

    // ---- how a call ended --------------------------------------------------------------------------

    @Test
    void eachResultNamesTheDecisionThatLetItsCallThroughAndSaysHowItEnded() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);
        proxy.handle(transfer(1));
        upstream = arguments -> CallToolResult.builder().addTextContent("no such account").isError(true).build();
        proxy.handle(transfer(2));
        upstream = arguments -> {
            throw new IllegalStateException("upstream timed out");
        };
        assertThatThrownBy(() -> proxy.handle(transfer(3))).hasMessage("upstream timed out");

        List<String> calls = new ArrayList<>();
        Map<Long, CallDecision> decisions = new HashMap<>();
        for (AuditRecord record : records()) {
            if (record.event() instanceof CallDecision decision) {
                decisions.put(record.seq(), decision);
            } else if (record.event() instanceof CallResult result) {
                assertThat(decisions.get(result.decisionSeq()).ref()).isEqualTo(result.ref());
                calls.add(result.ref() + " " + result.outcome());
            }
        }
        assertThat(calls).containsExactly("000000000001 OK", "000000000002 ERROR", "000000000003 UNKNOWN");
        // stderr shows the same, each line with the record it went into.
        assertThat(stderr).anyMatch(line -> line.matches("airlock: decision ref=000000000003 .* record=6:[0-9a-f]{64}"));
        assertThat(stderr).anyMatch(line -> line.matches(
                "airlock: result ref=000000000003 tool=brokerage__transfer outcome=unknown latencyMs=\\d+ record=7:[0-9a-f]{64}"));
    }

    // ---- stopping ----------------------------------------------------------------------------------

    @Test
    void stoppingWaitsBrieflyForARunningCallThenRecordsItAsUnknownAndALateResultIsNotWrittenAgain()
            throws Exception {
        AuditTrail trail = started(Duration.ofMillis(300));
        AirlockProxy proxy = proxy(trail);
        CountDownLatch running = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        upstream = arguments -> {
            running.countDown();
            answer.await();
            return done();
        };
        CompletableFuture<CallToolResult> call = CompletableFuture.supplyAsync(() -> proxy.handle(transfer(1)));
        assertThat(running.await(10, TimeUnit.SECONDS)).isTrue();

        long began = System.nanoTime();
        trail.stop();
        long tookMillis = (System.nanoTime() - began) / 1_000_000;

        // Stop waited its fixed time, then wrote the unknown result and the stop record, in that order.
        assertThat(tookMillis).isBetween(250L, 5_000L);
        List<AuditRecord> records = records();
        assertThat(records).extracting(r -> r.event().type())
                .containsExactly("start", "decision", "result", "stop");
        assertThat(((CallResult) records.get(2).event()).outcome()).isEqualTo(ResultOutcome.UNKNOWN);

        // The upstream answers after all. The agent still gets the answer, and nothing more is written.
        answer.countDown();
        assertThat(call.get(10, TimeUnit.SECONDS)).isSameAs(lastAnswer);
        assertThat(records()).hasSize(4);
        assertThat(stderr).contains("airlock: the call decided in record 2 ended (outcome ok) after airlock stopped"
                + " and recorded it as unknown; that result is not written again");
        AuditReport report = verify();
        assertThat(report.outcome()).isEqualTo(AuditReport.Outcome.INTACT);
        assertThat(report.stops()).isEqualTo(1);
    }

    @Test
    void aCallThatEndsWhileStoppingWaitsIsRecordedAsItEnded() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(30));
        AirlockProxy proxy = proxy(trail);
        CountDownLatch running = new CountDownLatch(1);
        upstream = arguments -> {
            running.countDown();
            Thread.sleep(200);
            return done();
        };
        CompletableFuture<CallToolResult> call = CompletableFuture.supplyAsync(() -> proxy.handle(transfer(1)));
        assertThat(running.await(10, TimeUnit.SECONDS)).isTrue();

        long began = System.nanoTime();
        trail.stop();

        // It did not wait the whole 30 seconds: only until the running call ended.
        assertThat((System.nanoTime() - began) / 1_000_000).isLessThan(10_000);
        assertThat(call.get(10, TimeUnit.SECONDS)).isSameAs(lastAnswer);
        List<AuditRecord> records = records();
        assertThat(records).extracting(r -> r.event().type()).containsExactly("start", "decision", "result", "stop");
        assertThat(((CallResult) records.get(2).event()).outcome()).isEqualTo(ResultOutcome.OK);
    }

    @Test
    void noNewCallIsTakenOnceStoppingBeganAndStoppingTwiceWritesOneStop() throws Exception {
        AuditTrail trail = started(Duration.ofSeconds(2));
        AirlockProxy proxy = proxy(trail);

        trail.stop();
        trail.stop();
        CallToolResult after = proxy.handle(transfer(1));

        assertThat(text(after)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted("000000000001"));
        assertThat(forwarded).isEmpty();
        assertThat(records()).extracting(r -> r.event().type()).containsExactly("start", "stop");
        assertThat(stderr).contains("airlock: refused the call 000000000001 because its decision was not recorded:"
                + " airlock is stopping");
        assertThat(stderr).anyMatch(line -> line.matches("airlock: stopped; the audit log .* ends at 2:[0-9a-f]{64}"));
    }

    @Test
    void stoppingBeforeTheLogWasOpenedWritesNothing() {
        AuditTrail trail = trail(Duration.ofSeconds(2));

        trail.stop();

        assertThat(logFile).doesNotExist();
    }

    // ---- helpers ------------------------------------------------------------------------------------

    private CallToolResult lastAnswer;

    private CallToolResult done() {
        lastAnswer = CallToolResult.builder().addTextContent("done").isError(false).build();
        return lastAnswer;
    }

    private AuditTrail trail(Duration drain) {
        return new AuditTrail(folder, approvals.instance(), start, AuditSink.startupLine(guardrails, approvals, false),
                disk::open, drain, stderr::add);
    }

    private AuditTrail started(Duration drain) throws AuditSink.NotRecorded {
        AuditTrail trail = trail(drain);
        trail.start();
        return trail;
    }

    private AirlockProxy proxy(AuditTrail trail) {
        ToolRegistry registry = new ToolRegistry();
        registry.register("brokerage", "transfer");
        AtomicInteger next = new AtomicInteger(1);
        AirlockProxy.Forwarder forwarder = (serverId, toolName, arguments) -> {
            forwarded.add(arguments);
            try {
                return upstream.call(arguments);
            } catch (RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        return new AirlockProxy(registry, forwarder, new PolicyEngine(guardrails.policy()), trail,
                () -> "%012x".formatted(next.getAndIncrement()), guardrails.lockfile(), "airlock.lock", approvals);
    }

    private static ToolLockfile lockfile() {
        return ToolLockfile.of(Map.of("brokerage__transfer", UpstreamTools.definition(TRANSFER)));
    }

    private List<AuditRecord> records() throws IOException {
        return Files.readAllLines(logFile).stream().map(AuditRecord::parse).toList();
    }

    private List<String> refs() throws IOException {
        return records().stream().map(AuditRecord::event)
                .filter(e -> e instanceof CallDecision).map(e -> ((CallDecision) e).ref()).toList();
    }

    private AuditReport verify() throws IOException {
        return AuditVerifier.verify(folder, null);
    }

    private static CallToolRequest transfer(int amount) {
        return CallToolRequest.builder("brokerage__transfer").arguments(Map.of("amount", amount)).build();
    }

    private static String text(CallToolResult result) {
        return ((TextContent) result.content().get(0)).text();
    }
}
