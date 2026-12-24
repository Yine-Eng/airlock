package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.audit.AuditEvent;
import io.github.yineeng.airlock.core.audit.AuditEvent.Approval;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditHead;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.audit.AuditRecord;
import io.github.yineeng.airlock.core.audit.AuditWriteException;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Evaluation;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * The audit sink airlock runs with: it writes the hash-chained audit log ({@link AuditLog}) and
 * one line per record to stderr.
 *
 * <p>What a failed record means for calls:
 * <ul>
 *   <li>A decision that is {@link AuditWriteException.Kind#NOT_WRITTEN not written} refuses that
 *       call only; the next call may be recorded and served.
 *   <li>Once the log is {@link AuditWriteException.Kind#BROKEN broken}, every decision fails, so
 *       airlock refuses every call until it is restarted.
 *   <li>A result that cannot be written is reported on stderr. The call has run either way, and its
 *       result still goes back to the agent.
 * </ul>
 *
 * <p>Stopping, in this order: take no new calls; wait up to {@link #DRAIN} for calls still running;
 * record the ones still running as {@link ResultOutcome#UNKNOWN}; write the stop record. A result
 * that arrives after that is reported on stderr and never written, so no call has two results.
 */
public final class AuditTrail implements AuditSink {

    /** How long stopping waits for calls still running before recording them as unknown. */
    public static final Duration DRAIN = Duration.ofSeconds(2);

    /**
     * How long stopping waits, after {@link #DRAIN}, for records already being written. Each one
     * gives up within {@link AuditLog#LOCK_TIMEOUT}; the extra second covers a record the writer has
     * begun.
     */
    static final Duration WRITES = AuditLog.LOCK_TIMEOUT.plusSeconds(1);

    /** Opens the audit log: {@link AuditLog#open} in production; tests open it on a disk that fills up. */
    @FunctionalInterface
    public interface Opener {
        AuditLog open(Path folder, String instance, Start start, Consumer<String> notices)
                throws AuditWriteException;
    }

    /** A forwarded call that has no result record yet. */
    private record Running(String ref, String tool, long forwardedAt) {
    }

    private final Path folder;
    private final String instance;
    private final Start start;
    private final String startupLine;
    private final Opener opener;
    private final Duration drain;
    private final Consumer<String> stderr;
    /** Held for the whole of {@link #stop()}, so a second call returns only once the first is done. */
    private final Object stopping = new Object();

    // Guarded by this.
    private AuditLog log;
    /** No new calls are taken. */
    private boolean closing;
    /** Calls still running were recorded as unknown; no more results are written. */
    private boolean stopped;
    /** Decision and result records being written right now. */
    private int writing;
    private final Map<Long, Running> running = new LinkedHashMap<>();
    private boolean brokenReported;

    AuditTrail(Path folder, String instance, Start start, String startupLine, Opener opener, Duration drain,
            Consumer<String> stderr) {
        this.folder = Objects.requireNonNull(folder, "folder");
        this.instance = Objects.requireNonNull(instance, "instance");
        this.start = Objects.requireNonNull(start, "start");
        this.startupLine = Objects.requireNonNull(startupLine, "startupLine");
        this.opener = Objects.requireNonNull(opener, "opener");
        this.drain = Objects.requireNonNull(drain, "drain");
        this.stderr = Objects.requireNonNull(stderr, "stderr");
    }

    /**
     * The audit trail for one airlock process. The log is opened by {@link #start()}.
     *
     * @param folder the audit folder, holding {@value AuditLog#FILE_NAME}
     * @param config the config file and the SHA-256 of the bytes it was parsed from
     * @param guardrailsWritable which guardrail files airlock's own user can write
     */
    public static AuditTrail of(Path folder, FileSnapshot config, Guardrails guardrails, ApprovalDesk approvals,
            Set<Guardrail> guardrailsWritable) {
        return new AuditTrail(folder, approvals.instance(),
                startRecord(config, guardrails, approvals, guardrailsWritable),
                AuditSink.startupLine(guardrails, approvals), AuditLog::open, DRAIN,
                line -> System.err.println(line));
    }

    /** What the start record says: the files in force, by the SHA-256 of the bytes that were parsed. */
    static Start startRecord(FileSnapshot config, Guardrails guardrails, ApprovalDesk approvals,
            Set<Guardrail> guardrailsWritable) {
        return new Start(AirlockProxy.VERSION, absolute(config.path()), config.sha256(),
                absolute(guardrails.policyFile()), guardrails.policySha256(),
                absolute(guardrails.lockfileFile()), guardrails.lockfileSha256(),
                absolute(approvals.decisionsFolder()), approvals.decisionsWritable(), guardrailsWritable,
                approvals.settings().requestTtl().toSeconds(), approvals.settings().approvalTtl().toSeconds());
    }

    private static String absolute(Path path) {
        return path.toAbsolutePath().normalize().toString();
    }

    @Override
    public void start() throws NotRecorded {
        AuditLog opened;
        try {
            opened = opener.open(folder, instance, start, this::log);
        } catch (AuditWriteException | RuntimeException e) {
            throw new NotRecorded(e.getMessage(), e);
        }
        synchronized (this) {
            log = opened;
        }
        stderr.accept(startupLine);
        // The head right after the start record: an anchor for 'airlock verify --expect-head' even if
        // this airlock is killed before it can write its stop record.
        log("audit log " + opened.file() + " starts this run at " + head(opened.startRecord()));
    }

    @Override
    public long decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation,
            CallFingerprint fingerprint, ApprovalDesk.Outcome approval) throws NotRecorded {
        String line = AuditSink.decisionLine(ref, tool, evaluation, fingerprint, approval);
        CallDecision event;
        try {
            event = new CallDecision(ref, tool.exposedName(), evaluation.decision(), evaluation.matchedRules(),
                    evaluation.reason(), fingerprint == null ? null : fingerprint.sha256(),
                    approval == null ? null : Approval.of(approval));
        } catch (RuntimeException e) {
            throw refused(line, ref, "the decision cannot be made into a record: " + e.getMessage(), e);
        }
        AuditLog target;
        synchronized (this) {
            if (log == null) {
                throw refused(line, ref, "the audit log is not open", null);
            }
            if (closing) {
                throw refused(line, ref, "airlock is stopping", null);
            }
            target = log;
            writing++;
        }
        AuditRecord record = null;
        boolean tooLate = false;
        try {
            record = target.append(event);
        } catch (AuditWriteException e) {
            if (e.kind() == AuditWriteException.Kind.BROKEN) {
                reportBroken(e);
            }
            throw refused(line, ref, e.getMessage(), e);
        } catch (IllegalStateException e) {
            throw refused(line, ref, "the audit log was stopped", e);
        } finally {
            synchronized (this) {
                writing--;
                if (record != null && event.forwarded()) {
                    if (stopped) {
                        // Written after stopping gave up waiting for it. The call is not made, so
                        // its decision is left without a result, which the verifier notes.
                        tooLate = true;
                    } else {
                        running.put(record.seq(), new Running(ref, event.tool(), System.nanoTime()));
                    }
                }
                notifyAll();
            }
        }
        if (tooLate) {
            throw refused(line + " record=" + head(record), ref, "airlock stopped while the decision was written",
                    null);
        }
        stderr.accept(line + " record=" + head(record));
        return record.seq();
    }

    /** Reports a call refused because its decision is not recorded, and returns the exception to throw. */
    private NotRecorded refused(String line, String ref, String why, Throwable cause) {
        stderr.accept(line.contains(" record=") ? line : line + " record=none");
        log("refused the call " + ref + " because its decision was not recorded: " + why);
        return new NotRecorded(why, cause);
    }

    @Override
    public void result(long decisionRecord, ResultOutcome outcome, long latencyMillis) {
        Running call;
        AuditLog target;
        synchronized (this) {
            call = stopped ? null : running.remove(decisionRecord);
            if (call != null) {
                target = log;
                writing++;
            } else {
                target = null;
            }
        }
        if (call == null) {
            log(stoppedNow()
                    ? "the call decided in record " + decisionRecord + " ended (outcome " + outcome.json()
                            + ") after airlock stopped and recorded it as unknown; that result is not written again"
                    : "no running call was decided in record " + decisionRecord + ", so its result is not written");
            return;
        }
        try {
            writeResult(target, decisionRecord, call, outcome, latencyMillis);
        } finally {
            synchronized (this) {
                writing--;
                notifyAll();
            }
        }
    }

    private synchronized boolean stoppedNow() {
        return stopped;
    }

    private void writeResult(AuditLog target, long decisionRecord, Running call, ResultOutcome outcome,
            long latencyMillis) {
        String line = "airlock: result ref=%s tool=%s outcome=%s latencyMs=%d".formatted(
                call.ref(), call.tool(), outcome.json(), latencyMillis);
        try {
            AuditRecord record = target.append(
                    new CallResult(call.ref(), call.tool(), decisionRecord, outcome, latencyMillis));
            stderr.accept(line + " record=" + head(record));
        } catch (AuditWriteException | RuntimeException e) {
            if (e instanceof AuditWriteException w && w.kind() == AuditWriteException.Kind.BROKEN) {
                reportBroken(w);
            }
            stderr.accept(line + " record=none");
            log("the result of the call " + call.ref() + " was not recorded (" + e.getMessage()
                    + "); the call ran, and its result went back to the agent");
        }
    }

    @Override
    public void stop() {
        synchronized (stopping) {
            AuditLog target;
            Map<Long, Running> unfinished;
            synchronized (this) {
                if (closing || log == null) {
                    closing = true;
                    return;
                }
                closing = true;
                awaitLocked(() -> writing == 0 && running.isEmpty(), drain);
                awaitLocked(() -> writing == 0, WRITES);
                stopped = true;
                unfinished = new LinkedHashMap<>(running);
                running.clear();
                target = log;
            }
            long now = System.nanoTime();
            unfinished.forEach((decisionRecord, call) -> writeResult(target, decisionRecord, call,
                    ResultOutcome.UNKNOWN, (now - call.forwardedAt()) / 1_000_000));
            try {
                AuditRecord record = target.stop();
                log("stopped; the audit log " + target.file() + " ends at " + head(record));
            } catch (AuditWriteException | RuntimeException e) {
                log("could not write the stop record to the audit log: " + e.getMessage());
            }
        }
    }

    /**
     * Waits, holding this object's monitor, until the condition holds or the time is up. An
     * interrupt does not cut the wait short; the thread's interrupt is set again afterwards.
     */
    private void awaitLocked(BooleanSupplier condition, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        boolean interrupted = false;
        while (!condition.getAsBoolean()) {
            long left = deadline - System.nanoTime();
            if (left <= 0) {
                break;
            }
            try {
                long millis = Math.max(1, left / 1_000_000);
                wait(millis);
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void reportBroken(AuditWriteException e) {
        synchronized (this) {
            if (brokenReported) {
                return;
            }
            brokenReported = true;
        }
        log("the audit log can no longer be written, so airlock refuses every call until it is restarted: "
                + e.getMessage());
    }

    private static AuditHead head(AuditRecord record) {
        return new AuditHead(record.seq(), record.hash());
    }

    private void log(String message) {
        stderr.accept("airlock: " + LogText.oneLine(message));
    }
}
