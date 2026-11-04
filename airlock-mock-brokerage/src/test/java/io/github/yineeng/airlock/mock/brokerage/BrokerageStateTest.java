package io.github.yineeng.airlock.mock.brokerage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigDecimal;
import java.util.Map;
import org.junit.jupiter.api.Test;

class BrokerageStateTest {

    private final BrokerageState state = new BrokerageState();

    @Test
    void transferMovesCashBetweenAccounts() {
        Map<String, Object> result = state.transfer("ACC-1001", "ACC-2001", new BigDecimal("250"), "USD", null, false);

        assertThat(result).containsEntry("transfer_id", "TRF-0001").containsEntry("amount", "250.00");
        assertThat(state.getBalance("ACC-1001")).containsEntry("cash", "24750.00");
        assertThat(state.getBalance("ACC-2001")).containsEntry("cash", "1450.00");
    }

    @Test
    void dryRunTransferReportsEffectWithoutApplyingIt() {
        Map<String, Object> result = state.transfer("ACC-1001", "ACC-2001", new BigDecimal("250"), "USD", null, true);

        assertThat(result).containsEntry("dry_run", true).containsEntry("from_cash_after", "24750.00");
        assertThat(state.getBalance("ACC-1001")).containsEntry("cash", "25000.00");
    }

    @Test
    void transferRejectsInsufficientFundsAndBadAmounts() {
        assertThatThrownBy(() -> state.transfer("ACC-2001", "ACC-1001", new BigDecimal("5000"), "USD", null, false))
                .isInstanceOf(BrokerageException.class).hasMessageContaining("insufficient cash");
        assertThatThrownBy(() -> state.transfer("ACC-1001", "ACC-2001", new BigDecimal("-1"), "USD", null, false))
                .hasMessageContaining("positive");
        assertThatThrownBy(() -> state.transfer("ACC-1001", "ACC-2001", new BigDecimal("1.001"), "USD", null, false))
                .hasMessageContaining("two decimal places");
        assertThatThrownBy(() -> state.transfer("ACC-1001", "ACC-1001", BigDecimal.ONE, "USD", null, false))
                .hasMessageContaining("must differ");
        assertThatThrownBy(() -> state.transfer("ACC-1001", "ACC-9999", BigDecimal.ONE, "USD", null, false))
                .hasMessageContaining("unknown account");
    }

    @Test
    void buyThenSellUpdatesCashAndPositions() {
        state.placeOrder("ACC-1001", "AAPL", "BUY", 10, null, false);
        assertThat(state.getBalance("ACC-1001"))
                .containsEntry("cash", "23100.00")
                .containsEntry("positions", Map.of("AAPL", 10L));

        state.placeOrder("ACC-1001", "AAPL", "SELL", 10, new BigDecimal("200.00"), false);
        assertThat(state.getBalance("ACC-1001"))
                .containsEntry("cash", "25100.00")
                .containsEntry("positions", Map.of());
    }

    @Test
    void orderRejectsUnknownSymbolAndOversell() {
        assertThatThrownBy(() -> state.placeOrder("ACC-1001", "ZZZZ", "BUY", 1, null, false))
                .hasMessageContaining("unknown symbol");
        assertThatThrownBy(() -> state.placeOrder("ACC-1001", "AAPL", "SELL", 1, null, false))
                .hasMessageContaining("insufficient position");
        assertThatThrownBy(() -> state.placeOrder("ACC-1001", "AAPL", "buy", 1, null, false))
                .hasMessageContaining("BUY or SELL");
    }

    @Test
    void updateAccountChangesOnlyNamedFields() {
        Map<String, Object> result = state.updateAccount("ACC-1001", Map.of("email", "new@example.com"));

        assertThat(result).containsEntry("updated", Map.of("email", "new@example.com"));
        assertThatThrownBy(() -> state.updateAccount("ACC-1001", Map.of()))
                .hasMessageContaining("at least one");
    }
}
