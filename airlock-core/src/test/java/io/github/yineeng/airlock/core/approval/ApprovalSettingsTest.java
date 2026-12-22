package io.github.yineeng.airlock.core.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ApprovalSettingsTest {

    @Test
    void defaultsAreOneHourToDecideAndFifteenMinutesToUseAnApproval() {
        assertThat(ApprovalSettings.DEFAULTS.requestTtl()).isEqualTo(Duration.ofHours(1));
        assertThat(ApprovalSettings.DEFAULTS.approvalTtl()).isEqualTo(Duration.ofMinutes(15));
    }

    @ParameterizedTest
    @CsvSource({"1m, PT1M", "15m, PT15M", "90m, PT1H30M", "1h, PT1H", "24h, PT24H"})
    void readsWholeMinutesAndHours(String text, Duration expected) {
        assertThat(ApprovalSettings.duration(text)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "15", "0m", "015m", "15s", "1d", "15M", "1.5h", " 15m", "15m ", "-5m", "PT15M", "123456m"})
    void acceptsNoOtherWayOfWritingADuration(String text) {
        assertThatThrownBy(() -> ApprovalSettings.duration(text))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("'" + text + "' is not a duration: use whole minutes or hours, e.g. 15m or 1h");
    }

    @Test
    void acceptsTheBoundsThemselves() {
        new ApprovalSettings(Duration.ofMinutes(1), Duration.ofMinutes(1));
        new ApprovalSettings(Duration.ofHours(24), Duration.ofHours(24));
    }

    @Test
    void rejectsLimitsOutsideOneMinuteToOneDay() {
        assertThatThrownBy(() -> new ApprovalSettings(Duration.ofSeconds(59), Duration.ofSeconds(30)))
                .hasMessage("request_ttl (59s) must be between 1m and 24h");
        assertThatThrownBy(() -> new ApprovalSettings(Duration.ofHours(25), Duration.ofMinutes(15)))
                .hasMessage("request_ttl (25h) must be between 1m and 24h");
        assertThatThrownBy(() -> new ApprovalSettings(Duration.ofHours(1), Duration.ofSeconds(30)))
                .hasMessage("approval_ttl (30s) must be between 1m and 24h");
    }

    @Test
    void anApprovalCannotOutliveTheCallItApproves() {
        assertThatThrownBy(() -> new ApprovalSettings(Duration.ofMinutes(30), Duration.ofMinutes(90)))
                .hasMessage("approval_ttl (90m) must not be longer than request_ttl (30m)");
    }
}
