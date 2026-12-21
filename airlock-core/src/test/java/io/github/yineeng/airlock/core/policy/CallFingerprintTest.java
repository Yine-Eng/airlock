package io.github.yineeng.airlock.core.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import java.math.BigDecimal;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

class CallFingerprintTest {

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .build();

    private static CallFingerprint fingerprint(String tool, String argumentsJson) {
        return CallFingerprint.of(new ToolCall(tool, JSON.readValue(argumentsJson, new TypeReference<Map<String, Object>>() { })));
    }

    private static final String TRANSFER = "{\"from_account\": \"ACC-1\", \"to_account\": \"ACC-2\", "
            + "\"amount\": 1000.5, \"currency\": \"USD\", \"memo\": \"café\"}";

    @Test
    void matchesAFingerprintComputedIndependently() {
        // Expected values computed with Node.js (crypto.createHash("sha256")) over the same text,
        // so this checks the Java hashing against an independent implementation.
        CallFingerprint f = fingerprint("brokerage__transfer", TRANSFER);

        assertThat(f.canonicalJson()).isEqualTo("{\"arguments\":{\"amount\":1000.5,\"currency\":\"USD\","
                + "\"from_account\":\"ACC-1\",\"memo\":\"café\",\"to_account\":\"ACC-2\"},"
                + "\"format\":\"airlock.call.v1\",\"tool\":\"brokerage__transfer\"}");
        assertThat(f.sha256()).isEqualTo("805593b248fb566f27a5f6e58d3a3dcdd2caeec7be18b4366a814e5cb0a25cd3");
    }

    @Test
    void theSameCallWrittenDifferentlyHasTheSameFingerprint() {
        CallFingerprint a = fingerprint("brokerage__transfer", TRANSFER);
        CallFingerprint b = fingerprint("brokerage__transfer",
                "{\"memo\":\"café\",\"currency\":\"USD\",\"amount\":1000.50,\"to_account\":\"ACC-2\",\"from_account\":\"ACC-1\"}");
        CallFingerprint c = fingerprint("brokerage__transfer",
                "{ \"amount\" : 1.0005e3 , \"currency\":\"USD\",\n \"to_account\":\"ACC-2\",\"from_account\":\"ACC-1\",\"memo\":\"café\" }");

        assertThat(a).isEqualTo(b).isEqualTo(c);
    }

    @Test
    void anyChangeToTheCallGivesADifferentFingerprint() {
        List<CallFingerprint> fingerprints = List.of(
                fingerprint("brokerage__transfer", TRANSFER),
                fingerprint("brokerage__transfer", TRANSFER.replace("1000.5", "1000.51")),
                fingerprint("brokerage__transfer", TRANSFER.replace("ACC-2", "ACC-3")),
                fingerprint("brokerage__transfer", TRANSFER.replace("\"to_account\": \"ACC-2\"", "\"to_account\": \"ACC-2 \"")),
                fingerprint("brokerage__transfer", TRANSFER.replace("1000.5", "\"1000.5\"")),
                fingerprint("brokerage__transfer", TRANSFER.replace("}", ", \"dry_run\": false}")),
                fingerprint("brokerage__place_order", TRANSFER),
                fingerprint("Brokerage__transfer", TRANSFER));

        Set<String> distinct = new HashSet<>();
        fingerprints.forEach(f -> distinct.add(f.sha256()));
        assertThat(distinct).hasSameSizeAs(fingerprints);
    }

    @Test
    void theToolIsPartOfTheFingerprint() {
        // An approval for one tool must never fit a call to another with the same arguments.
        assertThat(fingerprint("brokerage__transfer", "{}")).isNotEqualTo(fingerprint("brokerage__get_balance", "{}"));
    }

    @Test
    void theFormatNameIsPartOfWhatIsHashed() {
        assertThat(fingerprint("t", "{}").canonicalJson())
                .isEqualTo("{\"arguments\":{},\"format\":\"airlock.call.v1\",\"tool\":\"t\"}");
    }

    @Test
    void theFingerprintIs64LowercaseHexDigits() {
        assertThat(fingerprint("t", "{\"a\": 1}").sha256()).matches("[0-9a-f]{64}");
    }

    @Test
    void aCallWithNoExactCanonicalFormCannotBeFingerprinted() {
        ToolCall call = new ToolCall("brokerage__transfer", Map.of("amount", new BigDecimal("1000.00000000000001")));

        assertThatThrownBy(() -> CallFingerprint.of(call))
                .isInstanceOf(CanonicalJsonException.class)
                .hasMessageStartingWith("$.arguments.amount: number has more precision");
    }
}
