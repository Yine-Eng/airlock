package io.github.yineeng.airlock.core.canonical;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The expected outputs in src/test/resources/rfc8785 were produced by JavaScript itself (see
 * generate-vectors.js there): RFC 8785 defines number and string output by ECMAScript's rules, so
 * a JavaScript engine is the reference, not this Java code.
 */
class CanonicalJsonTest {

    private static String text(int... codePoints) {
        return new String(codePoints, 0, codePoints.length);
    }

    private static String resource(String name) throws IOException {
        try (InputStream in = CanonicalJsonTest.class.getResourceAsStream("/rfc8785/" + name)) {
            assertThat(in).as("test resource %s", name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** Lines of a generated CSV, as (first field, rest of line). The rest may contain commas. */
    private static Stream<Arguments> csv(String name) throws IOException {
        return resource(name).lines()
                .filter(line -> !line.startsWith("#"))
                .map(line -> Arguments.of(line.substring(0, line.indexOf(',')), line.substring(line.indexOf(',') + 1)));
    }

    // ---- agreement with the JavaScript reference -----------------------------------------------

    @Nested
    class MatchesTheReference {

        static Stream<Arguments> numbers() throws IOException {
            return csv("numbers.csv");
        }

        static Stream<Arguments> strings() throws IOException {
            return csv("strings.csv");
        }

        @ParameterizedTest(name = "{0} -> {1}")
        @MethodSource("numbers")
        void writesEveryReferenceDoubleExactlyAsJavaScriptDoes(String bits, String expected) {
            double d = Double.longBitsToDouble(Long.parseUnsignedLong(bits, 16));

            assertThat(CanonicalJson.write(d)).isEqualTo(expected);
        }

        @ParameterizedTest(name = "{1}")
        @MethodSource("numbers")
        void acceptsEveryReferenceNumberAsAnExactDecimalAndWritesItTheSameWay(String bits, String expected) {
            // The reference text is the shortest form of a double, so as an exact decimal it must
            // pass the "no hidden precision" check and come out unchanged.
            assertThat(CanonicalJson.write(new BigDecimal(expected))).isEqualTo(expected);
        }

        @ParameterizedTest(name = "U+{0}")
        @MethodSource("strings")
        void writesEveryReferenceCharacterExactlyAsJavaScriptDoes(String codePoint, String expected) {
            assertThat(CanonicalJson.write(text(Integer.parseInt(codePoint, 16)))).isEqualTo(expected);
        }

        @Test
        void hasAReasonableNumberOfReferenceValues() {
            // Guards against an empty or truncated resource file silently passing every test above.
            assertThat(assertDoesNotThrowCount("numbers.csv")).isGreaterThan(2_000);
            assertThat(assertDoesNotThrowCount("strings.csv")).isEqualTo(141);
        }

        private long assertDoesNotThrowCount(String name) {
            try {
                return csv(name).count();
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }
    }

    // ---- the examples printed in RFC 8785 ------------------------------------------------------

    @Nested
    class Rfc8785Examples {

        @ParameterizedTest(name = "{0} -> {1}")
        @CsvSource({
            // RFC 8785, Appendix B: IEEE 754 bits and their canonical text.
            "0000000000000000, 0",
            "8000000000000000, 0",
            "0000000000000001, 5e-324",
            "8000000000000001, -5e-324",
            "7fefffffffffffff, 1.7976931348623157e+308",
            "ffefffffffffffff, -1.7976931348623157e+308",
            "4340000000000000, 9007199254740992",
            "c340000000000000, -9007199254740992",
            "4430000000000000, 295147905179352830000",
            "44b52d02c7e14af5, 9.999999999999997e+22",
            "44b52d02c7e14af6, 1e+23",
            "44b52d02c7e14af7, 1.0000000000000001e+23",
            "444b1ae4d6e2ef4e, 999999999999999700000",
            "444b1ae4d6e2ef4f, 999999999999999900000",
            "444b1ae4d6e2ef50, 1e+21",
            "3eb0c6f7a0b5ed8c, 9.999999999999997e-7",
            "3eb0c6f7a0b5ed8d, 0.000001",
            "41b3de4355555553, 333333333.3333332",
            "41b3de4355555554, 333333333.33333325",
            "41b3de4355555555, 333333333.3333333",
            "41b3de4355555556, 333333333.3333334",
            "41b3de4355555557, 333333333.33333343",
            "becbf647612f3696, -0.0000033333333333333333",
            "43143ff3c1cb0959, 1424953923781206.2",
        })
        void writesTheAppendixBNumbers(String bits, String expected) {
            assertThat(CanonicalJson.write(Double.longBitsToDouble(Long.parseUnsignedLong(bits, 16)))).isEqualTo(expected);
        }

        @Test
        void sortsKeysByUtf16CodeUnitsAsInSection323() {
            Map<String, Object> object = new LinkedHashMap<>();
            object.put(text(0x20ac), "Euro Sign");
            object.put("\r", "Carriage Return");
            object.put(text(0xfb33), "Hebrew Letter Dalet With Dagesh");
            object.put("1", "One");
            object.put(text(0x1f600), "Emoji: Grinning Face");
            object.put(text(0x80), "Control");
            object.put(text(0xf6), "Latin Small Letter O With Diaeresis");

            // The emoji is stored as two UTF-16 units starting 0xD83D, which sorts before 0xFB33.
            assertThat(CanonicalJson.write(object)).isEqualTo("{"
                    + "\"\\r\":\"Carriage Return\","
                    + "\"1\":\"One\","
                    + "\"" + text(0x80) + "\":\"Control\","
                    + "\"" + text(0xf6) + "\":\"Latin Small Letter O With Diaeresis\","
                    + "\"" + text(0x20ac) + "\":\"Euro Sign\","
                    + "\"" + text(0x1f600) + "\":\"Emoji: Grinning Face\","
                    + "\"" + text(0xfb33) + "\":\"Hebrew Letter Dalet With Dagesh\"}");
        }

        @Test
        void reproducesTheSection324ExampleWhenNumbersAreReadAsDoubles() throws IOException {
            // Read the way RFC 8785 assumes: every number as a double.
            Object parsed = JsonMapper.builder().build().readValue(resource("example-input.json"), Object.class);

            assertThat(CanonicalJson.write(parsed)).isEqualTo(resource("example-output.json"));
        }

        @Test
        void rejectsTheSection324ExampleWhenNumbersAreReadExactly() throws IOException {
            // 333333333.33333329 has more digits than a double holds; plain RFC 8785 rounds it to
            // 333333333.3333333. airlock refuses to sign something other than what was sent.
            Object parsed = JsonMapper.builder().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS).build()
                    .readValue(resource("example-input.json"), Object.class);

            assertThatThrownBy(() -> CanonicalJson.write(parsed))
                    .isInstanceOf(CanonicalJsonException.class)
                    .hasMessage("$.numbers[0]: number has more precision than canonical JSON (RFC 8785) can hold, "
                            + "so it cannot be written exactly");
        }
    }

    // ---- layout --------------------------------------------------------------------------------

    @Nested
    class Layout {

        @Test
        void writesLiteralsAndEmptyContainers() {
            List<Object> values = new ArrayList<>();
            values.add(null);
            values.addAll(List.of(true, false, Map.of(), List.of()));

            assertThat(CanonicalJson.write(values)).isEqualTo("[null,true,false,{},[]]");
        }

        @Test
        void sortsNestedKeysAndKeepsListOrder() {
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("b", 2);
            inner.put("a", 1);
            Map<String, Object> outer = new LinkedHashMap<>();
            outer.put("z", List.of(3, 1, 2));
            outer.put("m", inner);

            assertThat(CanonicalJson.write(outer)).isEqualTo("{\"m\":{\"a\":1,\"b\":2},\"z\":[3,1,2]}");
        }

        @Test
        void givesTheSameTextHoweverTheJsonWasLaidOut() {
            JsonMapper exact = JsonMapper.builder().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS).build();
            Object a = exact.readValue("{\"amount\": 1000, \"to\": \"B\", \"meta\": {\"y\": 1.50, \"x\": [1e2]}}", Object.class);
            Object b = exact.readValue("{\"meta\":{\"x\":[100],\"y\":1.5},\"to\":\"B\",\"amount\":1e3}", Object.class);

            assertThat(CanonicalJson.write(a)).isEqualTo(CanonicalJson.write(b))
                    .isEqualTo("{\"amount\":1000,\"meta\":{\"x\":[100],\"y\":1.5},\"to\":\"B\"}");
        }
    }

    // ---- numbers in every Java type ------------------------------------------------------------

    @Nested
    class NumberTypes {

        static Stream<Arguments> oneThousand() {
            return Stream.of(
                    Arguments.of(1000), Arguments.of(1000L), Arguments.of((short) 1000), Arguments.of(1000.0),
                    Arguments.of(1000.0f), Arguments.of(BigInteger.valueOf(1000)), Arguments.of(new BigDecimal("1000.000")),
                    Arguments.of(new BigDecimal("1E+3")));
        }

        @ParameterizedTest
        @MethodSource("oneThousand")
        void writesOneNumberTheSameWayWhateverTypeHoldsIt(Object n) {
            assertThat(CanonicalJson.write(n)).isEqualTo("1000");
        }

        @Test
        void writesBytesAndNegativeZero() {
            assertThat(CanonicalJson.write((byte) -7)).isEqualTo("-7");
            assertThat(CanonicalJson.write(-0.0)).isEqualTo("0");
        }

        @Test
        void writesAFloatAsTheDoubleItReallyIs() {
            // 0.1f is really 0.100000001490116119384765625; as a double, that is written like this.
            assertThat(CanonicalJson.write(0.1f)).isEqualTo("0.10000000149011612");
        }
    }

    // ---- values that have no exact canonical form ----------------------------------------------

    @Nested
    class Rejected {

        private static final String TOO_PRECISE =
                "number has more precision than canonical JSON (RFC 8785) can hold, so it cannot be written exactly";

        @ParameterizedTest
        @CsvSource({
            "1000.00000000000001",
            "0.30000000000000001",
            "9007199254740993",
            "9223372036854775807",
            "333333333.33333329",
        })
        void rejectsANumberADoubleCannotHoldExactly(String number) {
            assertThatThrownBy(() -> CanonicalJson.write(Map.of("amount", new BigDecimal(number))))
                    .isInstanceOf(CanonicalJsonException.class)
                    .hasMessage("$.amount: " + TOO_PRECISE);
        }

        @Test
        void rejectsLongAndBigIntegerValuesPastTwoToTheFiftyThree() {
            assertThat(CanonicalJson.write(9007199254740992L)).isEqualTo("9007199254740992");
            assertThatThrownBy(() -> CanonicalJson.write(9007199254740993L)).hasMessage("$: " + TOO_PRECISE);
            assertThatThrownBy(() -> CanonicalJson.write(BigInteger.TWO.pow(53).add(BigInteger.ONE)))
                    .hasMessage("$: " + TOO_PRECISE);
        }

        @Test
        void rejectsANumberTooLargeForADouble() {
            assertThatThrownBy(() -> CanonicalJson.write(new BigDecimal("1e400")))
                    .hasMessage("$: number is too large for canonical JSON");
        }

        @ParameterizedTest
        @MethodSource("notFinite")
        void rejectsNotANumberAndInfinity(Object n) {
            assertThatThrownBy(() -> CanonicalJson.write(List.of(n)))
                    .hasMessage("$[0]: not-a-number and infinity have no JSON form");
        }

        static Stream<Object> notFinite() {
            return Stream.of(Double.NaN, Double.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY);
        }

        @Test
        void neverRepeatsTheRejectedValue() {
            assertThatThrownBy(() -> CanonicalJson.write(Map.of("pin", new BigDecimal("4321.98765432109876"))))
                    .message().doesNotContain("4321").doesNotContain("98765");
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("brokenText")
        void rejectsTextThatIsNotValidUnicode(String name, String broken) {
            assertThatThrownBy(() -> CanonicalJson.write(Map.of("memo", broken)))
                    .hasMessage("$.memo: text is not valid Unicode (unpaired surrogate)");
            assertThatThrownBy(() -> CanonicalJson.write(Map.of(broken, "x")))
                    .isInstanceOf(CanonicalJsonException.class);
        }

        static Stream<Arguments> brokenText() {
            char high = (char) 0xD83D;
            char low = (char) 0xDE00;
            return Stream.of(
                    Arguments.of("lone high surrogate", "a" + high + "b"),
                    Arguments.of("lone low surrogate", "a" + low),
                    Arguments.of("high surrogate at the end", "a" + high),
                    Arguments.of("pair in the wrong order", "" + low + high));
        }

        @Test
        void acceptsAProperSurrogatePair() {
            assertThat(CanonicalJson.write(text(0x1f600))).isEqualTo("\"" + text(0x1f600) + "\"");
        }

        @Test
        void rejectsAKeyThatIsNotText() {
            assertThatThrownBy(() -> CanonicalJson.write(Map.of("outer", Map.of(1, "x"))))
                    .hasMessage("$.outer: object key 1 is not text");
        }

        @Test
        void rejectsValuesThatAreNotJson() {
            assertThatThrownBy(() -> CanonicalJson.write(List.of(LocalDate.of(2026, 1, 1))))
                    .hasMessage("$[0]: LocalDate is not a JSON value");
            assertThatThrownBy(() -> CanonicalJson.write(new AtomicInteger(5)))
                    .hasMessage("$: unsupported number type AtomicInteger");
        }

        @Test
        void reportsTheFirstProblemInWritingOrder() {
            // Keys are written in sorted order, so "a" is reached before "b" whatever the map's order.
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("b", List.of(LocalDate.of(2026, 1, 1)));
            map.put("a", Map.of("deeper", new AtomicInteger(5)));

            assertThatThrownBy(() -> CanonicalJson.write(map)).hasMessage("$.a.deeper: unsupported number type AtomicInteger");
        }
    }

    /**
     * Nesting is limited to 100 levels, and checking the limit must never exhaust the stack. Each
     * case runs on a thread with a small, fixed stack, so the result does not depend on the machine,
     * its default stack size or how far the JIT has compiled the writer. A recursive writer passed
     * these cases on some machines and overflowed on others.
     */
    @Nested
    class Nesting {

        private static final long SMALL_STACK_BYTES = 256 * 1024;

        @Test
        void theLimitIsOneHundredLevels() {
            assertThat(CanonicalJson.MAX_DEPTH).isEqualTo(100);
        }

        @ParameterizedTest(name = "{0}")
        @CsvSource({"lists", "objects"})
        void acceptsOneHundredLevels(String shape) {
            Object result = onSmallStack(() -> CanonicalJson.write(nested(shape, 100)));

            assertThat(result).isEqualTo(open(shape).repeat(100) + "\"x\"" + close(shape).repeat(100));
        }

        @ParameterizedTest(name = "{0}, {1} levels")
        @CsvSource({"lists, 101", "lists, 50000", "objects, 101", "objects, 50000"})
        void rejectsDeeperNestingAtTheFirstValueTooDeep(String shape, int levels) {
            Object result = onSmallStack(() -> CanonicalJson.write(nested(shape, levels)));

            assertThat(result).isInstanceOf(CanonicalJsonException.class);
            assertThat(((Throwable) result).getMessage())
                    .isEqualTo("$" + step(shape).repeat(101) + ": nested more than 100 levels deep");
        }

        /** "x" inside {@code levels} lists, or inside {@code levels} objects with the single key "k". */
        private static Object nested(String shape, int levels) {
            Object value = "x";
            for (int i = 0; i < levels; i++) {
                value = shape.equals("lists") ? List.of(value) : Map.of("k", value);
            }
            return value;
        }

        private static String open(String shape) {
            return shape.equals("lists") ? "[" : "{\"k\":";
        }

        private static String close(String shape) {
            return shape.equals("lists") ? "]" : "}";
        }

        /** How the error path grows by one level. */
        private static String step(String shape) {
            return shape.equals("lists") ? "[0]" : ".k";
        }

        /** Runs the task on a thread with a small stack; returns its result, or what it threw. */
        private static Object onSmallStack(Supplier<Object> task) {
            Object[] outcome = new Object[1];
            Thread thread = new Thread(null, () -> {
                try {
                    outcome[0] = task.get();
                } catch (Throwable t) { // StackOverflowError included: the test must see it, not lose it
                    outcome[0] = t;
                }
            }, "small-stack", SMALL_STACK_BYTES);
            thread.start();
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted", e);
            }
            return outcome[0];
        }
    }

    @Test
    void arbitraryJsonParsedExactlyRoundTripsThroughItsCanonicalForm() {
        // Canonical text, read back and written again, must not change: the form is a fixed point.
        JsonMapper exact = JsonMapper.builder().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS).build();
        String json = "{\"b\":[1.5,-0.000001,1e21,\"t\\n\",null,{\"z\":false,\"a\":true}],\"a\":9007199254740992}";
        String once = CanonicalJson.write(exact.readValue(json, new TypeReference<Map<String, Object>>() { }));
        String twice = CanonicalJson.write(exact.readValue(once, new TypeReference<Map<String, Object>>() { }));

        assertThat(twice).isEqualTo(once)
                .isEqualTo("{\"a\":9007199254740992,\"b\":[1.5,-0.000001,1e+21,\"t\\n\",null,{\"a\":true,\"z\":false}]}");
    }
}
