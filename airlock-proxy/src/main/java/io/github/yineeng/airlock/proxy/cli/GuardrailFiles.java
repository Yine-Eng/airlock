package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.lock.LockfileException;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.Policy;
import io.github.yineeng.airlock.core.policy.PolicyException;
import io.github.yineeng.airlock.core.policy.PolicyLoader;
import io.github.yineeng.airlock.proxy.FileSnapshot;
import io.github.yineeng.airlock.proxy.Guardrails;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads the policy and lockfile for the commands, turning every failure into one message. */
final class GuardrailFiles {

    private GuardrailFiles() {
    }

    /** A startup problem, already worded for the operator. */
    static final class Problem extends Exception {

        private static final long serialVersionUID = 1L;

        Problem(String message) {
            super(message);
        }
    }

    record LoadedPolicy(FileSnapshot file, Policy policy) {
    }

    static LoadedPolicy policy(Path path) throws Problem {
        if (!Files.isRegularFile(path)) {
            throw new Problem("policy file not found: " + path);
        }
        FileSnapshot file = read(path);
        try {
            return new LoadedPolicy(file, PolicyLoader.parse(file.text(), path.toString()));
        } catch (PolicyException e) {
            throw new Problem(e.getMessage());
        }
    }

    static Guardrails guardrails(Path policyPath, Path lockfilePath, Path configPath) throws Problem {
        LoadedPolicy policy = policy(policyPath);
        if (!Files.isRegularFile(lockfilePath)) {
            throw new Problem("no lockfile at " + lockfilePath + ": run 'airlock lock --config " + configPath
                    + "' to review and approve the upstream tools");
        }
        FileSnapshot lock = read(lockfilePath);
        ToolLockfile lockfile;
        try {
            lockfile = ToolLockfile.parse(lock.text(), lockfilePath.toString());
        } catch (LockfileException e) {
            throw new Problem(e.getMessage());
        }
        return new Guardrails(policyPath, policy.file().sha256(), policy.policy(),
                lockfilePath, lock.sha256(), lockfile);
    }

    private static FileSnapshot read(Path path) throws Problem {
        try {
            return FileSnapshot.read(path);
        } catch (IOException e) {
            throw new Problem("cannot read " + path + ": " + e.getMessage());
        }
    }
}
