package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.GuardrailCheck;
import io.github.yineeng.airlock.core.permission.ItemKind;
import io.github.yineeng.airlock.core.permission.Who;
import io.github.yineeng.airlock.proxy.WritableByAirlock;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The permission checks of {@code serve} and {@code lock}: who besides their owner could change
 * the guardrail files. Every refusal is printed on stderr, and the command then exits with 2.
 * Paths and account names can hold any character, so every line goes through
 * {@link LogText#oneLine}.
 */
final class PermissionChecks {

    private final GuardrailCheck check;
    private final Consumer<String> stderr;

    PermissionChecks(GuardrailCheck check, Consumer<String> stderr) {
        this.check = check;
        this.stderr = stderr;
    }

    static PermissionChecks forThisMachine() {
        return new PermissionChecks(GuardrailCheck.forThisMachine(), line -> System.err.println(line));
    }

    /** Checks one item and prints why it is refused, if it is. */
    Finding check(Path path, ItemKind kind, Optional<Who> configOwner) {
        Finding finding = check.check(path, kind, configOwner);
        finding.refusals().forEach(refusal -> stderr.accept("airlock: unsafe permissions: " + LogText.oneLine(refusal)));
        return finding;
    }

    static boolean anyRefused(Finding... findings) {
        return Stream.of(findings).anyMatch(Finding::refused);
    }

    /** What {@code serve} found, once the decisions and audit folders exist. */
    record Serve(Finding config, Finding policy, Finding lockfile, Finding decisions, Finding audit) {

        /** The one answer the start record, the startup line and the warnings all use. */
        WritableByAirlock writable() {
            Set<Guardrail> guardrails = EnumSet.noneOf(Guardrail.class);
            if (config.writableByAirlock()) {
                guardrails.add(Guardrail.CONFIG);
            }
            if (policy.writableByAirlock()) {
                guardrails.add(Guardrail.POLICY);
            }
            if (lockfile.writableByAirlock()) {
                guardrails.add(Guardrail.LOCKFILE);
            }
            return new WritableByAirlock(guardrails, decisions.writableByAirlock());
        }

        /**
         * The owners line, then a warning for whatever airlock's own user could change. The audit
         * folder is meant to be airlock's to write, so it gets no warning.
         */
        List<String> lines() {
            List<String> lines = new ArrayList<>();
            String owners = "airlock: guardrail owners: config " + owner(config) + ", policy " + owner(policy)
                    + ", lockfile " + owner(lockfile) + ", decisions " + owner(decisions) + ", audit " + owner(audit);
            List<String> others = Stream.of(config, policy, lockfile, decisions, audit)
                    .flatMap(finding -> finding.otherOwners().stream())
                    .map(Who::name).distinct().toList();
            if (!others.isEmpty()) {
                owners += "; folders on the way also owned by " + String.join(", ", others);
            }
            lines.add(LogText.oneLine(owners));

            List<Finding> writable = Stream.of(config, policy, lockfile).filter(Finding::writableByAirlock).toList();
            if (!writable.isEmpty()) {
                lines.add(LogText.oneLine("airlock: warning: the user airlock runs as can change "
                        + writable.stream().map(finding -> finding.path().toString()).collect(Collectors.joining(", "))
                        + ", so anything running as that user, an upstream tool included, could change airlock's"
                        + " guardrails; make them read-only to that user"));
            }
            if (decisions.writableByAirlock()) {
                lines.add(LogText.oneLine("airlock: warning: airlock can write to " + decisions.path()
                        + ", so anything running as this user, an upstream tool included, could approve calls;"
                        + " make that folder read-only to the user airlock runs as"));
            }
            return lines;
        }

        private static String owner(Finding finding) {
            return finding.owner().map(Who::name).orElse("(missing)");
        }
    }
}
