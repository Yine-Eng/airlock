package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.proxy.JsonRpcEnvelope.Rejection;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JsonRpcEnvelopeTest {

    private static Optional<Rejection> check(String line) {
        return JsonRpcEnvelope.check(line.getBytes(StandardCharsets.UTF_8));
    }

    /** The error reply airlock would send for a line that must be rejected. */
    private static String reply(String line) {
        Optional<Rejection> rejection = check(line);
        assertThat(rejection).as("expected %s to be rejected", line).isPresent();
        return new String(JsonRpcEnvelope.errorReply(rejection.get()), StandardCharsets.UTF_8);
    }

    private static String expected(String id, int code, String message) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"error\":{\"code\":" + code + ",\"message\":\"" + message + "\"}}";
    }

    // ---- accepted ------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
        // request, with params and with a nested arguments object
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"t\",\"arguments\":{\"a\":1}}}",
        // request without params, string id
        "{\"jsonrpc\":\"2.0\",\"id\":\"req-7\",\"method\":\"ping\"}",
        // request with an id too big for a long
        "{\"jsonrpc\":\"2.0\",\"id\":123456789012345678901234567890,\"method\":\"ping\"}",
        // notification: no id
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
        // responses to requests the server sent
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32000,\"message\":\"no\",\"data\":{\"x\":1}}}",
        // members JSON-RPC does not define are ignored by the SDK, so they are harmless
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"extra\":true}",
        // non-ASCII text and surrounding whitespace, including the \r of a CRLF line ending
        "  {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"memo\":\"café ✓ 漢字\"}}\r",
    })
    void acceptsWellFormedMessages(String line) {
        assertThat(check(line)).isEmpty();
    }

    // ---- parse errors (-32700): the id cannot be trusted, so it is null -------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "this is not json                                                      | invalid JSON",
        "{\"jsonrpc\":\"2.0\",\"id\":1,                                        | invalid JSON",
        "{'jsonrpc':'2.0','id':1,'method':'ping'}                               | invalid JSON",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} // comment          | invalid JSON",
        "{\"jsonrpc\":\"2.0\",\"id\":01,\"method\":\"ping\"}                    | invalid JSON",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"n\":NaN}} | invalid JSON",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} {\"id\":2}          | more than one JSON value on a line",
    })
    void rejectsAnythingThatIsNotStrictJson(String line, String problem) {
        assertThat(reply(line)).isEqualTo(expected("null", -32700, "Parse error: " + problem));
    }

    @Test
    void rejectsADuplicateKeyAnywhereInTheMessage() {
        // The JSON-RPC version of {"amount": 5, "amount": 5000}, deep inside the tool arguments.
        String line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                + "\"params\":{\"name\":\"t\",\"arguments\":{\"amount\":5,\"amount\":5000}}}";

        assertThat(reply(line)).isEqualTo(expected("null", -32700, "Parse error: a key appears twice in one object"));
    }

    @Test
    void rejectsADuplicateIdOrMethod() {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\"}"))
                .isEqualTo(expected("null", -32700, "Parse error: a key appears twice in one object"));
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"method\":\"tools/call\"}"))
                .isEqualTo(expected("null", -32700, "Parse error: a key appears twice in one object"));
    }

    @Test
    void rejectsBytesThatAreNotUtf8() {
        byte[] line = {'{', '"', 'a', '"', ':', '"', (byte) 0xC3, (byte) 0x28, '"', '}'};

        assertThat(JsonRpcEnvelope.check(line)).get().extracting(Rejection::code, Rejection::message)
                .containsExactly(-32700, "Parse error: message is not valid UTF-8");
    }

    @Test
    void rejectsAbsurdlyDeepNestingWithoutCrashing() {
        String deep = "[".repeat(5_000) + "]".repeat(5_000);
        String line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"x\":" + deep + "}}";

        assertThat(reply(line)).isEqualTo(expected("null", -32700, "Parse error: message is nested too deeply"));
    }

    @Test
    void acceptsNestingUpToFiveHundredLevelsAndRejectsOneMore() {
        // The limit is set explicitly; this fails if it, or a library default it relies on, moves.
        assertThat(JsonRpcEnvelope.MAX_NESTING_DEPTH).isEqualTo(500);
        assertThat(check(nestedTo(500))).isEmpty();
        assertThat(reply(nestedTo(501))).isEqualTo(expected("null", -32700, "Parse error: message is nested too deeply"));
    }

    /** A valid request nested exactly {@code levels} deep: the message, its params, then lists. */
    private static String nestedTo(int levels) {
        int lists = levels - 2;
        return "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"x\":" + "[".repeat(lists) + "]".repeat(lists) + "}}";
    }

    // ---- invalid requests (-32600) -------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"\"hello\"", "123", "true", "null", "[]",
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]"})
    void rejectsAnythingButAnObjectIncludingBatches(String line) {
        assertThat(reply(line)).isEqualTo(expected("null", -32600,
                "Invalid Request: message must be a JSON object (batches are not supported)"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "{\"id\":7,\"method\":\"ping\"}                      | 7",
        "{\"jsonrpc\":\"1.0\",\"id\":7,\"method\":\"ping\"}  | 7",
        "{\"jsonrpc\":2.0,\"id\":\"a\",\"method\":\"ping\"}  | \"a\"",
        "{\"jsonrpc\":\"2.0 \",\"method\":\"ping\"}          | null",
    })
    void requiresJsonRpcVersionTwoAndAnswersWithTheIdWhenItCan(String line, String id) {
        assertThat(reply(line)).isEqualTo(expected(id, -32600, "Invalid Request: jsonrpc must be \\\"2.0\\\""));
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "{}", "[1]", "true", "1.5"})
    void requiresTheIdToBeAStringOrAnInteger(String id) {
        // MCP forbids a null id; a fractional id cannot be compared exactly.
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"ping\"}"))
                .isEqualTo(expected("null", -32600, "Invalid Request: id must be a string or an integer"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"5", "\"\"", "null", "{}"})
    void requiresTheMethodToBeANonEmptyString(String method) {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":" + method + "}"))
                .isEqualTo(expected("4", -32600, "Invalid Request: method must be a non-empty string"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"x\"", "[1, 2]", "5", "null"})
    void requiresParamsToBeAnObject(String params) {
        // MCP parameters are always named, never a positional list.
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\",\"params\":" + params + "}"))
                .isEqualTo(expected("4", -32600, "Invalid Request: params must be an object"));
    }

    @Test
    void rejectsAMessageThatIsBothARequestAndAResponse() {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\",\"result\":{}}"))
                .isEqualTo(expected("4", -32600, "Invalid Request: a message cannot have both method and result or error"));
    }

    @Test
    void requiresAResponseToHaveAnId() {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"result\":{}}"))
                .isEqualTo(expected("null", -32600, "Invalid Request: a response must have an id"));
    }

    @Test
    void rejectsAResponseWithBothResultAndError() {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{},\"error\":{\"code\":1,\"message\":\"m\"}}"))
                .isEqualTo(expected("4", -32600, "Invalid Request: a response cannot have both result and error"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"boom\"", "{}", "{\"code\":1}", "{\"message\":\"m\"}",
        "{\"code\":\"1\",\"message\":\"m\"}", "{\"code\":1.5,\"message\":\"m\"}", "{\"code\":1,\"message\":2}"})
    void requiresAnErrorToHaveAnIntegerCodeAndAStringMessage(String error) {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4,\"error\":" + error + "}")).isEqualTo(expected("4", -32600,
                "Invalid Request: error must be an object with an integer code and a string message"));
    }

    @Test
    void rejectsAnObjectThatIsNeitherARequestNorAResponse() {
        assertThat(reply("{\"jsonrpc\":\"2.0\",\"id\":4}")).isEqualTo(
                expected("4", -32600, "Invalid Request: message must be a request, notification or response"));
    }

    // ---- what is said back ---------------------------------------------------------------------

    @Test
    void answersAStringIdAsTheSameString() {
        assertThat(reply("{\"jsonrpc\":\"1.0\",\"id\":\"abc-123\",\"method\":\"ping\"}"))
                .startsWith("{\"jsonrpc\":\"2.0\",\"id\":\"abc-123\",");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"password\":\"hunter2\"",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"a\":\"hunter2\",\"a\":\"hunter2\"}}",
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"password\":\"hunter2\"}}",
        "hunter2",
    })
    void neverRepeatsTheMessageContentInTheReply(String line) {
        // Rejection messages end up in logs; they describe the problem without quoting the input.
        assertThat(reply(line)).doesNotContain("hunter2").doesNotContain("password");
    }
}
