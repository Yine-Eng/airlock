package io.github.yineeng.airlock.mock.brokerage;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * In-memory brokerage ledger. Deterministic: every process starts from the same seed data, and
 * prices come from a fixed quote table. All operations are synchronized so concurrent calls see a
 * consistent ledger.
 *
 * <p>Operations return plain maps that the server serializes as the tool result. Business rule
 * violations throw {@link BrokerageException}, which the server reports as a tool error.
 */
public final class BrokerageState {

    public static final String CURRENCY = "USD";

    private static final Map<String, BigDecimal> QUOTES = Map.of(
            "AAPL", new BigDecimal("190.00"),
            "MSFT", new BigDecimal("410.00"),
            "NVDA", new BigDecimal("120.00"),
            "VTI", new BigDecimal("265.00"));

    private final Map<String, Account> accounts = new TreeMap<>();
    private int nextOrderNumber = 1;
    private int nextTransferNumber = 1;

    public BrokerageState() {
        accounts.put("ACC-1001", new Account("ACC-1001", "Primary brokerage", new BigDecimal("25000.00"),
                "owner@example.com", "+1-555-0100", "1 Main St, Bluefield, WV"));
        accounts.put("ACC-1002", new Account("ACC-1002", "Savings", new BigDecimal("5000.00"),
                "owner@example.com", "+1-555-0100", "1 Main St, Bluefield, WV"));
        accounts.put("ACC-2001", new Account("ACC-2001", "Joint account", new BigDecimal("1200.00"),
                "joint@example.com", "+1-555-0199", "9 Oak Ave, Princeton, WV"));
    }

    public synchronized Map<String, Object> getBalance(String accountId) {
        Account account = require(accountId);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("account_id", account.id);
        result.put("name", account.name);
        result.put("currency", CURRENCY);
        result.put("cash", account.cash.toPlainString());
        result.put("positions", new TreeMap<>(account.positions));
        return result;
    }

    public synchronized Map<String, Object> placeOrder(String accountId, String symbol, String side, long quantity,
            BigDecimal limitPrice, boolean dryRun) {
        Account account = require(accountId);
        BigDecimal quote = QUOTES.get(symbol);
        if (quote == null) {
            throw new BrokerageException("unknown symbol: " + symbol);
        }
        if (quantity <= 0) {
            throw new BrokerageException("quantity must be positive");
        }
        if (limitPrice != null && limitPrice.signum() <= 0) {
            throw new BrokerageException("limit_price must be positive");
        }
        // Orders fill immediately at the quote, or at the limit price when one is given.
        BigDecimal price = limitPrice != null ? limitPrice : quote;
        BigDecimal notional = price.multiply(BigDecimal.valueOf(quantity)).setScale(2, RoundingMode.HALF_EVEN);
        long held = account.positions.getOrDefault(symbol, 0L);

        switch (side) {
            case "BUY" -> {
                if (account.cash.compareTo(notional) < 0) {
                    throw new BrokerageException("insufficient cash: need " + notional + ", have " + account.cash);
                }
            }
            case "SELL" -> {
                if (held < quantity) {
                    throw new BrokerageException("insufficient position: hold " + held + " " + symbol);
                }
            }
            default -> throw new BrokerageException("side must be BUY or SELL");
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("dry_run", dryRun);
        result.put("order_id", dryRun ? null : "ORD-%04d".formatted(nextOrderNumber));
        result.put("account_id", accountId);
        result.put("symbol", symbol);
        result.put("side", side);
        result.put("quantity", quantity);
        result.put("fill_price", price.toPlainString());
        result.put("notional", notional.toPlainString());

        if (!dryRun) {
            nextOrderNumber++;
            if (side.equals("BUY")) {
                account.cash = account.cash.subtract(notional);
                account.positions.put(symbol, held + quantity);
            } else {
                account.cash = account.cash.add(notional);
                long remaining = held - quantity;
                if (remaining == 0) {
                    account.positions.remove(symbol);
                } else {
                    account.positions.put(symbol, remaining);
                }
            }
        }
        result.put("cash_after", (dryRun ? projectedCash(account, side, notional) : account.cash).toPlainString());
        return result;
    }

    public synchronized Map<String, Object> transfer(String fromAccount, String toAccount, BigDecimal amount,
            String currency, String memo, boolean dryRun) {
        Account from = require(fromAccount);
        Account to = require(toAccount);
        if (from == to) {
            throw new BrokerageException("from_account and to_account must differ");
        }
        if (!CURRENCY.equals(currency)) {
            throw new BrokerageException("only USD is supported");
        }
        if (amount.signum() <= 0) {
            throw new BrokerageException("amount must be positive");
        }
        if (amount.scale() > 2) {
            throw new BrokerageException("amount has more than two decimal places");
        }
        if (from.cash.compareTo(amount) < 0) {
            throw new BrokerageException("insufficient cash: need " + amount + ", have " + from.cash);
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("dry_run", dryRun);
        result.put("transfer_id", dryRun ? null : "TRF-%04d".formatted(nextTransferNumber));
        result.put("from_account", fromAccount);
        result.put("to_account", toAccount);
        result.put("amount", amount.setScale(2).toPlainString());
        result.put("currency", currency);
        result.put("memo", memo);

        if (!dryRun) {
            nextTransferNumber++;
            from.cash = from.cash.subtract(amount);
            to.cash = to.cash.add(amount);
        }
        result.put("from_cash_after", (dryRun ? from.cash.subtract(amount) : from.cash).toPlainString());
        return result;
    }

    public synchronized Map<String, Object> updateAccount(String accountId, Map<String, String> fields) {
        Account account = require(accountId);
        if (fields.isEmpty()) {
            throw new BrokerageException("fields must contain at least one of email, phone, address");
        }
        Map<String, Object> changed = new LinkedHashMap<>();
        fields.forEach((field, value) -> {
            switch (field) {
                case "email" -> account.email = value;
                case "phone" -> account.phone = value;
                case "address" -> account.address = value;
                default -> throw new BrokerageException("unknown field: " + field);
            }
            changed.put(field, value);
        });
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("account_id", accountId);
        result.put("updated", changed);
        return result;
    }

    private static BigDecimal projectedCash(Account account, String side, BigDecimal notional) {
        return side.equals("BUY") ? account.cash.subtract(notional) : account.cash.add(notional);
    }

    private Account require(String accountId) {
        Account account = accounts.get(accountId);
        if (account == null) {
            throw new BrokerageException("unknown account: " + accountId);
        }
        return account;
    }

    private static final class Account {
        final String id;
        final String name;
        final Map<String, Long> positions = new TreeMap<>();
        BigDecimal cash;
        String email;
        String phone;
        String address;

        Account(String id, String name, BigDecimal cash, String email, String phone, String address) {
            this.id = id;
            this.name = name;
            this.cash = cash;
            this.email = email;
            this.phone = phone;
            this.address = address;
        }
    }
}
