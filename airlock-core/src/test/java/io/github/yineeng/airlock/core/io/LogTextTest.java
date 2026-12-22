package io.github.yineeng.airlock.core.io;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class LogTextTest {

    @Test
    void normalTextIsKeptAsItIs() {
        for (String text : List.of("", "a plain line", "Sören Müller, Zoë and Łukasz", "山田 太郎", "Привет",
                "مرحبا", "an emoji 😀 stays", "C:\\Users\\samps\\airlock.yaml", "quotes \" and ' stay",
                "unknown key (expected: decided_at, ref)")) {
            assertThat(LogText.oneLine(text)).as(text).isEqualTo(text);
        }
    }

    @Test
    void aForgedLogLineStaysOnTheLineItWasIn() {
        String forged = "x\nairlock: decision ref=000000000009 decision=allow";

        assertThat(LogText.oneLine(forged)).isEqualTo("x\\nairlock: decision ref=000000000009 decision=allow");
    }

    @ParameterizedTest(name = "{1}")
    @CsvSource(delimiter = '|', textBlock = """
            000a | line feed                   | \\n
            000d | carriage return             | \\r
            0009 | tab                         | \\t
            0000 | null                        | \\u0000
            001b | escape (terminal commands)  | \\u001b
            007f | delete                      | \\u007f
            0085 | next line (C1)              | \\u0085
            009b | control sequence (C1)       | \\u009b
            2028 | line separator              | \\u2028
            2029 | paragraph separator         | \\u2029
            202e | right-to-left override      | \\u202e
            2066 | left-to-right isolate       | \\u2066
            200f | right-to-left mark          | \\u200f
            061c | Arabic letter mark          | \\u061c
            200b | zero-width space            | \\u200b
            feff | byte order mark             | \\ufeff
            """)
    void escapesWhatCanBreakALineOrChangeHowItIsShown(String hex, String what, String expected) {
        String character = Character.toString(Integer.parseInt(hex, 16));

        assertThat(LogText.oneLine("a" + character + "b")).isEqualTo("a" + expected + "b");
    }

    @Test
    void escapesAnInvisibleCharacterBeyondTheFirst65536AsTwoHalves() {
        String languageTag = Character.toString(0xE0001);

        assertThat(LogText.oneLine(languageTag)).isEqualTo("\\udb40\\udc01");
    }

    @Test
    void escapesALoneHalfOfASurrogatePair() {
        assertThat(LogText.oneLine("a\ud800b\udc00")).isEqualTo("a\\ud800b\\udc00");
    }

    @Test
    void everyCodePointIsEitherKeptOrWrittenInPlainLetters() {
        Pattern escape = Pattern.compile("\\\\[nrt]|(\\\\u[0-9a-f]{4}){1,2}");
        List<String> wrong = new ArrayList<>();
        for (int codePoint = 0; codePoint <= Character.MAX_CODE_POINT; codePoint++) {
            String text = Character.toString(codePoint);
            String result = LogText.oneLine(text);
            int type = Character.getType(codePoint);
            boolean unsafe = type == Character.CONTROL || type == Character.FORMAT || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR || type == Character.SURROGATE;
            boolean right = unsafe ? escape.matcher(result).matches() : result.equals(text);
            if (!right) {
                wrong.add("U+%04X -> %s".formatted(codePoint, result));
            }
        }
        assertThat(wrong).isEmpty();
    }

    @Test
    void escapingTwiceChangesNothingMore() {
        String once = LogText.oneLine("a\nb\u2028c\u001b[2Kd\\e");

        assertThat(LogText.oneLine(once)).isEqualTo(once);
    }

    @Test
    void nullIsWrittenAsNull() {
        assertThat(LogText.oneLine(null)).isEqualTo("null");
    }

    @Test
    void aListHasOneLinePerItemAndNoOtherLineBreaks() {
        String list = LogText.list("cannot read f\nx", List.of("a: unknown key", "b\nairlock: forged", "c\u2028d"));

        assertThat(list).isEqualTo("cannot read f\\nx:\n  - a: unknown key\n  - b\\nairlock: forged\n  - c\\u2028d");
        assertThat(list.lines()).hasSize(4);
    }
}
