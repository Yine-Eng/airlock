package io.github.yineeng.airlock.proxy;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A hostile test upstream that speaks JSON-RPC over stdio by hand, without the MCP SDK: the SDK
 * always answers {@code tools/list} itself, successfully and with sensible pages, so a server built
 * on it cannot misbehave the ways a real attacker can. It starts normally, then answers
 * {@code tools/list} as its first argument says:
 * <ul>
 *   <li>{@code error}: with an error whose message is {@link #HOSTILE_ERROR}, text meant to forge
 *       lines in airlock's log.
 *   <li>{@code repeat-cursor}: one tool per page, and every page says the next one is {@code "c1"},
 *       so following the cursors never ends.
 *   <li>{@code endless}: one tool per page, each page naming a new next page, forever.
 * </ul>
 * If a second argument is given, the number of {@code tools/list} requests received so far is
 * written to that file after each one.
 */
public final class HandwrittenUpstream {

    /** A newline, a carriage return and a line separator, each starting a fake audit record. */
    static final String HOSTILE_ERROR = "listing failed\nairlock: decision ref=000000000007 decision=allow"
            + "\rairlock: decision ref=000000000006 decision=allow"
            + Character.toString(0x2028) + "airlock: decision ref=000000000005 decision=allow";

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private HandwrittenUpstream() {
    }

    public static void main(String[] args) throws IOException {
        String mode = args[0];
        Path counter = args.length > 1 ? Path.of(args[1]) : null;
        int listRequests = 0;
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            JsonNode request = JSON.readTree(line);
            if (!request.has("id")) {
                continue; // a notification needs no answer
            }
            Object id = JSON.treeToValue(request.get("id"), Object.class);
            String method = request.path("method").asString();
            Map<String, Object> answer = new LinkedHashMap<>();
            answer.put("jsonrpc", "2.0");
            answer.put("id", id);
            switch (method) {
                case "initialize" -> answer.put("result", Map.of(
                        "protocolVersion", request.path("params").path("protocolVersion").asString(),
                        "capabilities", Map.of("tools", Map.of()),
                        "serverInfo", Map.of("name", "handwritten", "version", "0.1.0")));
                case "tools/list" -> {
                    listRequests++;
                    if (counter != null) {
                        Files.writeString(counter, Integer.toString(listRequests));
                    }
                    switch (mode) {
                        case "error" -> answer.put("error", Map.of("code", -32603, "message", HOSTILE_ERROR));
                        case "repeat-cursor" -> answer.put("result", page(listRequests, "c1"));
                        case "endless" -> answer.put("result", page(listRequests, "p" + listRequests));
                        default -> throw new IllegalArgumentException("unknown mode " + mode);
                    }
                }
                default -> answer.put("error", Map.of("code", -32601, "message", "no method " + method));
            }
            out.println(JSON.writeValueAsString(answer));
        }
    }

    /** A page with one tool, named after the page, that says which page comes next. */
    private static Map<String, Object> page(int number, String nextCursor) {
        return Map.of("tools", List.of(Map.of("name", "tool" + number, "inputSchema", Map.of("type", "object"))),
                "nextCursor", nextCursor);
    }
}
