package io.github.yineeng.airlock.core.io;

import io.github.yineeng.airlock.core.approval.ApprovalDecision.Verdict;
import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalFolder;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Writes every kind of file airlock writes, through the code that writes it in airlock, in a
 * process started with a chosen umask: the approvals folders, a request file, a decision file, a
 * lockfile, the audit folder, the audit log and its lock file.
 */
public final class AirlockWritesChild {

    private static final Start START = new Start("0.1.0", "/srv/airlock/airlock.yaml", "c0".repeat(32),
            "/srv/airlock/policy.yaml", "af".repeat(32), "/srv/airlock/airlock.lock", "1f".repeat(32),
            "/srv/airlock/airlock.approvals/decisions", false, Set.of(), 3600, 900);

    private AirlockWritesChild() {
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        Path approvals = dir.resolve("airlock.approvals");

        ApprovalDesk desk = ApprovalDesk.open(approvals, ApprovalSettings.DEFAULTS, file -> List.of(), warning -> { });
        desk.hold(CallFingerprint.of(new ToolCall("brokerage__transfer", Map.of("amount", 5000))), () -> "000000000001");
        ApprovalFolder folder = new ApprovalFolder(approvals, Clock.systemUTC());
        folder.decide(folder.waiting("000000000001"), Verdict.APPROVE, "sampson");

        ToolLockfile.of(Map.of()).write(dir.resolve("airlock.lock"));

        AuditLog log = AuditLog.open(dir.resolve("airlock.audit"), "a1b2c3d4e5f6", START, notice -> { });
        log.stop();
    }
}
