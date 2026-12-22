package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.Policy;
import java.nio.file.Path;
import java.util.Objects;

/**
 * What the operator approved, as read at startup: the policy that decides each call and the
 * lockfile that says which tool definitions may be served, each with the fingerprint of the file
 * it came from.
 */
public record Guardrails(Path policyFile, String policySha256, Policy policy,
        Path lockfileFile, String lockfileSha256, ToolLockfile lockfile) {

    public Guardrails {
        Objects.requireNonNull(policyFile, "policyFile");
        Objects.requireNonNull(policySha256, "policySha256");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(lockfileFile, "lockfileFile");
        Objects.requireNonNull(lockfileSha256, "lockfileSha256");
        Objects.requireNonNull(lockfile, "lockfile");
    }
}
