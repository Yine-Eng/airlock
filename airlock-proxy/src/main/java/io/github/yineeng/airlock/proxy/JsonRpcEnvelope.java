package io.github.yineeng.airlock.proxy;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Checks one raw inbound message against JSON-RPC 2.0 as MCP uses it, before the MCP SDK sees it.
 *
 * <p>The SDK stops reading for good when a message fails to parse or has an unexpected shape: one
 * bad line (even an empty one) ends the whole session, and the client gets no error (MCP Java SDK
 * issue #1172). This check accepts only messages the SDK handles safely, and builds the JSON-RPC
 * error reply for everything else.
 *
 * <p>It is also stricter than the SDK where ambiguity could matter: a key that appears twice in
 * any object is rejected, so every reader of the message sees the same values.
 */
final class JsonRpcEnvelope {

    static final int PARSE_ERROR = -32700;
    static final int INVALID_REQUEST = -32600;

    /**
     * The deepest nesting accepted, counting the message object itself as the first level. This is
     * Jackson's current default, set here so that a library upgrade cannot change it unnoticed.
     * Tool arguments are held to a tighter limit when the call is fingerprinted.
     */
    static final int MAX_NESTING_DEPTH = 500;

    private static final JsonMapper STRICT = JsonMapper.builder(JsonFactory.builder()
                    .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_NESTING_DEPTH).build())
                    .build())
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    /**
     * Why a message was turned away.
     *
     * @param code the JSON-RPC error code
     * @param message a short description for the client; never contains the message's content
     * @param id the request id to answer, or JSON null when it cannot be determined
     */
    record Rejection(int code, String message, JsonNode id) {
    }

    private JsonRpcEnvelope() {
    }

    /** Returns empty if the message may be passed on, or why it must be rejected. */
    static Optional<Rejection> check(byte[] line) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(line))
                    .toString();
        } catch (CharacterCodingException e) {
            return reject(PARSE_ERROR, "Parse error: message is not valid UTF-8", null);
        }

        JsonNode root;
        try {
            root = STRICT.readTree(text);
        } catch (JacksonException e) {
            return reject(PARSE_ERROR, "Parse error: " + parseProblem(e), null);
        }
        if (root == null || root.isMissingNode()) {
            return reject(PARSE_ERROR, "Parse error: message is empty", null);
        }
        if (!root.isObject()) {
            return reject(INVALID_REQUEST, "Invalid Request: message must be a JSON object (batches are not supported)", null);
        }

        JsonNode id = root.get("id");
        JsonNode replyId = isValidId(id) ? id : null;

        JsonNode version = root.get("jsonrpc");
        if (version == null || !version.isString() || !version.stringValue().equals("2.0")) {
            return reject(INVALID_REQUEST, "Invalid Request: jsonrpc must be \"2.0\"", replyId);
        }
        if (id != null && !isValidId(id)) {
            return reject(INVALID_REQUEST, "Invalid Request: id must be a string or an integer", null);
        }

        boolean hasMethod = root.has("method");
        boolean hasResult = root.has("result");
        boolean hasError = root.has("error");

        if (hasMethod) {
            // A request (with id) or a notification (without).
            if (hasResult || hasError) {
                return reject(INVALID_REQUEST, "Invalid Request: a message cannot have both method and result or error", replyId);
            }
            JsonNode method = root.get("method");
            if (!method.isString() || method.stringValue().isEmpty()) {
                return reject(INVALID_REQUEST, "Invalid Request: method must be a non-empty string", replyId);
            }
            JsonNode params = root.get("params");
            if (params != null && !params.isObject()) {
                return reject(INVALID_REQUEST, "Invalid Request: params must be an object", replyId);
            }
            return Optional.empty();
        }

        if (hasResult || hasError) {
            // A response to a request the server sent to the client.
            if (id == null) {
                return reject(INVALID_REQUEST, "Invalid Request: a response must have an id", null);
            }
            if (hasResult && hasError) {
                return reject(INVALID_REQUEST, "Invalid Request: a response cannot have both result and error", replyId);
            }
            if (hasError && !isValidErrorObject(root.get("error"))) {
                return reject(INVALID_REQUEST, "Invalid Request: error must be an object with an integer code and a string message", replyId);
            }
            return Optional.empty();
        }

        return reject(INVALID_REQUEST, "Invalid Request: message must be a request, notification or response", replyId);
    }

    /** The rejection for a message over the size limit. Its id cannot be read safely, so it is null. */
    static Rejection tooLarge(int maxMessageBytes) {
        return new Rejection(INVALID_REQUEST, "Invalid Request: message is larger than " + maxMessageBytes + " bytes",
                JsonNodeFactory.instance.nullNode());
    }

    /** The JSON-RPC error reply for a rejection, without a trailing newline. */
    static byte[] errorReply(Rejection rejection) {
        JsonNodeFactory nodes = JsonNodeFactory.instance;
        ObjectNode error = nodes.objectNode();
        error.put("code", rejection.code());
        error.put("message", rejection.message());
        ObjectNode reply = nodes.objectNode();
        reply.put("jsonrpc", "2.0");
        reply.set("id", rejection.id());
        reply.set("error", error);
        return STRICT.writeValueAsBytes(reply);
    }

    /**
     * MCP forbids a null id. Fractional numbers are allowed by JSON-RPC but discouraged, and are
     * rejected here so ids compare exactly.
     */
    private static boolean isValidId(JsonNode id) {
        return id != null && (id.isString() || id.isIntegralNumber());
    }

    private static boolean isValidErrorObject(JsonNode error) {
        return error.isObject()
                && error.has("code") && error.get("code").isIntegralNumber()
                && error.has("message") && error.get("message").isString();
    }

    /** Names the kind of parse failure without quoting the message's content back. */
    private static String parseProblem(JacksonException e) {
        String detail = String.valueOf(e.getOriginalMessage());
        if (detail.startsWith("Duplicate Object property")) {
            return "a key appears twice in one object";
        }
        if (detail.contains("nesting depth")) {
            return "message is nested too deeply";
        }
        if (detail.startsWith("Trailing token")) {
            return "more than one JSON value on a line";
        }
        return "invalid JSON";
    }

    private static Optional<Rejection> reject(int code, String message, JsonNode id) {
        return Optional.of(new Rejection(code, message, id == null ? JsonNodeFactory.instance.nullNode() : id));
    }
}
