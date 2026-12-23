package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.policy.Decision;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;

/**
 * A separate airlock-like process for {@link AuditLogProcessTest}, writing to a shared audit log.
 * It prints {@code ready} once its start record is written, and each mode then does one thing:
 * <ul>
 *   <li>{@code append <folder> <instance> <count>}: waits for a line on stdin, then appends
 *       {@code count} decisions for the tools {@code <instance>-0}, {@code <instance>-1}, ... and stops.
 *   <li>{@code loop <folder> <instance>}: appends decisions until it is killed.
 *   <li>{@code die-mid-write <folder> <instance>}: writes half of a decision record, forces it to
 *       disk and halts at once, while holding the lock, as a process killed mid-write would.
 *   <li>{@code hold <folder>}: takes the lock, prints {@code locked}, and holds it until killed.
 * </ul>
 */
public final class AuditLogChild {

    static final Start START = new Start("0.1.0", "/srv/airlock/airlock.yaml", "c0".repeat(32),
            "/srv/airlock/policy.yaml", "af".repeat(32), "/srv/airlock/airlock.lock", "1f".repeat(32),
            "/srv/airlock/airlock.approvals/decisions", false, Set.of(), 3600, 900);

    private AuditLogChild() {
    }

    static CallDecision decision(String tool) {
        return new CallDecision("3f9c2a71b04e", tool, Decision.ALLOW, List.of(), "allowed by default",
                "e3".repeat(32), null);
    }

    private static void say(String line) {
        System.out.println(line);
        System.out.flush();
    }

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        Path folder = Path.of(args[1]);
        switch (mode) {
            case "append" -> {
                AuditLog log = AuditLog.open(folder, args[2], START, notice -> { });
                say("ready");
                new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
                for (int i = 0; i < Integer.parseInt(args[3]); i++) {
                    log.append(decision(args[2] + "-" + i));
                }
                log.stop();
            }
            case "loop" -> {
                AuditLog log = AuditLog.open(folder, args[2], START, notice -> { });
                say("ready");
                for (int i = 0; ; i++) {
                    log.append(decision(args[2] + "-" + i));
                }
            }
            case "die-mid-write" -> {
                int[] writes = {0};
                AuditLog.Output output = (channel, bytes, position) -> {
                    if (writes[0]++ == 0) {
                        AuditLog.DIRECT.write(channel, bytes, position);
                        return;
                    }
                    ByteBuffer half = bytes.duplicate();
                    half.limit(bytes.position() + bytes.remaining() / 2);
                    AuditLog.DIRECT.write(channel, half, position);
                    channel.force(true);
                    // Gone at once, lock held, no clean-up: as if killed.
                    Runtime.getRuntime().halt(9);
                };
                AuditLog log = AuditLog.open(folder, args[2], START, notice -> { }, Clock.systemUTC(),
                        AuditLog.LOCK_TIMEOUT, output);
                say("ready");
                log.append(decision(args[2] + "-0"));
            }
            case "hold" -> {
                AuditLock.Held held = AuditLock.acquire(folder.resolve(AuditLog.LOCK_NAME), Duration.ofSeconds(5));
                say("locked");
                Thread.sleep(Long.MAX_VALUE);
                held.close();
            }
            default -> throw new IllegalArgumentException(mode);
        }
    }
}
