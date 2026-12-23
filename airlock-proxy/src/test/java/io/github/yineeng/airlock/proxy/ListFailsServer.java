package io.github.yineeng.airlock.proxy;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A test upstream that starts normally, then answers {@code tools/list} with an error whose message
 * is {@link #HOSTILE_ERROR}: text meant to forge lines in airlock's log. It speaks JSON-RPC over
 * stdio by hand, without the MCP SDK, so nothing on its side can tidy the message up.
 */
public final class ListFailsServer {

    /** A newline, a carriage return and a line separator, each starting a fake audit record. */
    static final String HOSTILE_ERROR = "listing failed\nairlock: decision ref=000000000007 decision=allow"
            + "\rairlock: decision ref=000000000006 decision=allow"
            + Character.toString(0x2028) + "airlock: decision ref=000000000005 decision=allow";

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private ListFailsServer() {
    }

    public static void main(String[] args) throws IOException {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            JsonNode request = JSON.readTree(line);
            if (!request.has("id")) {
                continue; // a notification needs no answer
            }
            Object id = JSON.treeToValue(request.get("id"), Object.class);
            String method = request.path("method").asString();
            Map<String, Object> answer = switch (method) {
                case "initialize" -> Map.of("jsonrpc", "2.0", "id", id, "result", Map.of(
                        "protocolVersion", request.path("params").path("protocolVersion").asString(),
                        "capabilities", Map.of("tools", Map.of()),
                        "serverInfo", Map.of("name", "list-fails", "version", "0.1.0")));
                case "tools/list" -> Map.of("jsonrpc", "2.0", "id", id,
                        "error", Map.of("code", -32603, "message", HOSTILE_ERROR));
                default -> Map.of("jsonrpc", "2.0", "id", id,
                        "error", Map.of("code", -32601, "message", "no method " + method));
            };
            out.println(JSON.writeValueAsString(answer));
        }
    }
}
