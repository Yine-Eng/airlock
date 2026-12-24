package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import java.util.EnumSet;
import java.util.Set;

/**
 * What airlock's own user could change, as the permission checks found: the guardrail files, and
 * whether it could add a decision. One answer, used by the start record, the startup line and the
 * warnings.
 */
public record WritableByAirlock(Set<Guardrail> guardrails, boolean decisions) {

    public WritableByAirlock {
        guardrails = guardrails.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(guardrails));
    }
}
