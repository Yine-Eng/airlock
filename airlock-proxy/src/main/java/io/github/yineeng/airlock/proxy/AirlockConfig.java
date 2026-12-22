package io.github.yineeng.airlock.proxy;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Top-level proxy configuration, read from YAML by {@link ConfigLoader}.
 *
 * @param policy the policy file that decides every tool call. {@link ConfigLoader} resolves a
 *     relative path against the directory of the config file, so the pair always travels together
 * @param upstreams the MCP servers airlock launches and fronts
 */
public record AirlockConfig(String policy, List<Upstream> upstreams) {

    /** The policy file as a path. */
    public Path policyFile() {
        return Path.of(policy);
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
