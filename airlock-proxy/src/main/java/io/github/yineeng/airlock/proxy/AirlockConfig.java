package io.github.yineeng.airlock.proxy;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Top-level proxy configuration, read from YAML by {@link ConfigLoader}.
 *
 * @param policy the policy file that decides every tool call. {@link ConfigLoader} resolves a
 *     relative path against the directory of the config file, so the pair always travels together
 * @param upstreams the MCP servers airlock launches and fronts
 * @param approvals how long calls wait for approval and approvals last; optional
 */
public record AirlockConfig(String policy, List<Upstream> upstreams, Approvals approvals) {

    /** The policy file as a path. */
    public Path policyFile() {
        return Path.of(policy);
    }

    /**
     * The approval time limits: those configured, the defaults for any left out.
     *
     * @throws IllegalArgumentException if a configured limit is invalid; {@link ConfigLoader}
     *     reports this when the config is loaded
     */
    public ApprovalSettings approvalSettings() {
        return approvals == null ? ApprovalSettings.DEFAULTS : approvals.settings();
    }

    /**
     * The optional {@code approvals:} section.
     *
     * @param requestTtl how long a held call waits for a decision, e.g. {@code 1h}
     * @param approvalTtl how long an approval stays usable, e.g. {@code 15m}
     */
    public record Approvals(@JsonProperty("request_ttl") String requestTtl,
            @JsonProperty("approval_ttl") String approvalTtl) {

        ApprovalSettings settings() {
            Duration request = requestTtl == null ? ApprovalSettings.DEFAULTS.requestTtl()
                    : duration("request_ttl", requestTtl);
            Duration approval = approvalTtl == null ? ApprovalSettings.DEFAULTS.approvalTtl()
                    : duration("approval_ttl", approvalTtl);
            try {
                return new ApprovalSettings(request, approval);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("approvals." + e.getMessage(), e);
            }
        }

        private static Duration duration(String key, String text) {
            try {
                return ApprovalSettings.duration(text);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("approvals." + key + ": " + e.getMessage(), e);
            }
        }
    }

    /**
     * One upstream MCP server, launched as a subprocess speaking MCP over stdio.
     *
     * @param id short identifier used as the tool namespace, e.g. {@code brokerage}
     * @param command executable to launch; relative paths resolve against the working directory
     * @param args arguments passed to the command
     * @param env extra environment variables for the subprocess
     */
    public record Upstream(String id, String command, List<String> args, Map<String, String> env) {

        public Upstream {
            args = args == null ? List.of() : List.copyOf(args);
            env = env == null ? Map.of() : Map.copyOf(env);
        }
    }
}
