package io.github.yineeng.airlock.proxy.cli;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.Who;
import io.github.yineeng.airlock.proxy.WritableByAirlock;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class PermissionChecksTest {

    private static final Who ALICE = new Who("alice", 1001);
    private static final Who AIRLOCK = new Who("airlock", 1000);

    private static Finding found(String path, Who owner, boolean writable, Who... otherOwners) {
        return new Finding(Path.of(path), Path.of(path), true, List.of(), writable, Optional.of(owner), List.of(otherOwners));
    }

    @Test
    void theStartRecordAndTheWarningsGetOneAnswer() {
        PermissionChecks.Serve found = new PermissionChecks.Serve(
                found("/srv/airlock.yaml", ALICE, false), found("/srv/policy.yaml", AIRLOCK, true),
                found("/srv/airlock.lock", ALICE, true), found("/srv/airlock.approvals/decisions", ALICE, true),
                found("/srv/airlock.audit", AIRLOCK, true));

        assertThat(found.writable()).isEqualTo(new WritableByAirlock(Set.of(Guardrail.POLICY, Guardrail.LOCKFILE), true));
        assertThat(found.lines()).containsExactly(
                "airlock: guardrail owners: config alice, policy airlock, lockfile alice, decisions alice, audit airlock",
                "airlock: warning: the user airlock runs as can change " + Path.of("/srv/policy.yaml") + ", "
                        + Path.of("/srv/airlock.lock") + ", so anything running as that user, an upstream tool"
                        + " included, could change airlock's guardrails; make them read-only to that user",
                "airlock: warning: airlock can write to " + Path.of("/srv/airlock.approvals/decisions")
                        + ", so anything running as this user, an upstream tool included, could approve calls;"
                        + " make that folder read-only to the user airlock runs as");
    }

    /** The audit folder is meant to be airlock's to write: no warning for it. */
    @Test
    void nothingAirlockCanChangeGivesNoWarningAndAWritableAuditFolderIsExpected() {
        PermissionChecks.Serve found = new PermissionChecks.Serve(
                found("/srv/airlock.yaml", ALICE, false), found("/srv/policy.yaml", ALICE, false),
                found("/srv/airlock.lock", ALICE, false), found("/srv/airlock.approvals/decisions", ALICE, false),
                found("/srv/airlock.audit", AIRLOCK, true));

        assertThat(found.writable()).isEqualTo(new WritableByAirlock(Set.of(), false));
        assertThat(found.lines()).singleElement().asString().startsWith("airlock: guardrail owners: ");
    }

    @Test
    void ownersOfFoldersOnTheWayAreNamedOnce() {
        Who bob = new Who("bob", 1003);
        PermissionChecks.Serve found = new PermissionChecks.Serve(
                found("/srv/airlock.yaml", ALICE, false, bob), found("/srv/policy.yaml", ALICE, false, bob),
                found("/srv/airlock.lock", ALICE, false, bob), found("/srv/airlock.approvals/decisions", ALICE, false, bob, AIRLOCK),
                found("/srv/airlock.audit", AIRLOCK, true, bob, ALICE));

        assertThat(found.lines().getFirst()).endsWith("; folders on the way also owned by bob, airlock, alice");
    }

    /** Paths and account names can hold any character; each line stays one line. */
    @Test
    void oddCharactersInNamesStayOnOneLine() {
        Who odd = new Who("eve\nairlock: guardrail owners: fake", 1004);
        PermissionChecks.Serve found = new PermissionChecks.Serve(
                found("/srv/airlock.yaml", odd, false), found("/srv/policy.yaml", ALICE, false),
                found("/srv/airlock.lock", ALICE, false), found("/srv/airlock.approvals/decisions", ALICE, false),
                found("/srv/airlock.audit", AIRLOCK, true));

        assertThat(found.lines()).singleElement().asString().doesNotContain("\n").contains("eve\\nairlock");
    }
}
