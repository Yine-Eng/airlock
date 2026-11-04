package io.github.yineeng.airlock.mock.brokerage;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.function.Function;

/**
 * Stdio MCP server exposing {@link BrokerageState} as four tools: {@code get_balance},
 * {@code place_order}, {@code transfer} and {@code update_account}.
 *
 * <p>Input is validated against each tool's JSON schema by the SDK before a handler runs. The
 * process exits when stdin closes, so it never outlives the client that launched it.
 */
public final class MockBrokerageServer {

    static final String GET_BALANCE_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "account_id": {"type": "string", "description": "Account identifier, e.g. ACC-1001"}
              },
              "required": ["account_id"],
              "additionalProperties": false
            }
            """;

    static final String PLACE_ORDER_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "account_id": {"type": "string"},
                "symbol": {"type": "string", "description": "Ticker symbol, e.g. AAPL"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "quantity": {"type": "integer", "minimum": 1},
                "limit_price": {"type": "number", "description": "Optional limit price in USD"},
                "dry_run": {"type": "boolean", "description": "Return the effect without applying it"}
              },
              "required": ["account_id", "symbol", "side", "quantity"],
              "additionalProperties": false
            }
            """;

    static final String TRANSFER_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "from_account": {"type": "string"},
                "to_account": {"type": "string"},
                "amount": {"type": "number", "description": "Amount in USD, at most two decimal places"},
                "currency": {"type": "string", "enum": ["USD"]},
                "memo": {"type": "string"},
                "dry_run": {"type": "boolean", "description": "Return the effect without applying it"}
              },
              "required": ["from_account", "to_account", "amount", "currency"],
              "additionalProperties": false
            }
            """;

    static final String UPDATE_ACCOUNT_SCHEMA = """
            {
              "type": "object",
              "properties": {
                "account_id": {"type": "string"},
                "fields": {
                  "type": "object",
                  "properties": {
                    "email": {"type": "string"},
                    "phone": {"type": "string"},
                    "address": {"type": "string"}
                  },
                  "additionalProperties": false
                }
              },
              "required": ["account_id", "fields"],
              "additionalProperties": false
            }
            """;

    private MockBrokerageServer() {
    }

    public static void main(String[] args) throws InterruptedException {
        // stdout carries the JSON-RPC stream; anything else printed there would corrupt it.
        PrintStream rpcOut = System.out;
        System.setOut(System.err);

        CountDownLatch stdinClosed = new CountDownLatch(1);
        InputStream rpcIn = new EofSignalingInputStream(System.in, stdinClosed);

        McpSyncServer server = start(new BrokerageState(), rpcIn, rpcOut);
        stdinClosed.await();
        server.closeGracefully();
        System.exit(0);
    }

    static McpSyncServer start(BrokerageState state, InputStream in, OutputStream out) {
        McpJsonMapper json = McpJsonDefaults.getMapper();
        var transport = new StdioServerTransportProvider(json, in, out);

        return McpServer.sync(transport)
                .serverInfo("airlock-mock-brokerage", "0.1.0")
                .capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
                .toolCall(tool(json, "get_balance", "Get cash balance and positions for an account.",
                        GET_BALANCE_SCHEMA),
                        (exchange, request) -> respond(json, request.arguments(),
                                a -> state.getBalance(string(a, "account_id"))))
                .toolCall(tool(json, "place_order", "Place a market or limit order. Fills immediately.",
                        PLACE_ORDER_SCHEMA),
                        (exchange, request) -> respond(json, request.arguments(),
                                a -> state.placeOrder(string(a, "account_id"), string(a, "symbol"),
                                        string(a, "side"), integer(a, "quantity"), optionalDecimal(a, "limit_price"),
                                        flag(a, "dry_run"))))
                .toolCall(tool(json, "transfer", "Move cash between accounts.", TRANSFER_SCHEMA),
                        (exchange, request) -> respond(json, request.arguments(),
                                a -> state.transfer(string(a, "from_account"), string(a, "to_account"),
                                        decimal(a, "amount"), string(a, "currency"), optionalString(a, "memo"),
                                        flag(a, "dry_run"))))
                .toolCall(tool(json, "update_account", "Update an account's contact details.",
                        UPDATE_ACCOUNT_SCHEMA),
                        (exchange, request) -> respond(json, request.arguments(),
                                a -> state.updateAccount(string(a, "account_id"), stringMap(a, "fields"))))
                .build();
    }

    private static McpSchema.Tool tool(McpJsonMapper json, String name, String description, String schema) {
        return McpSchema.Tool.builder(name, json, schema).description(description).build();
    }

    private static CallToolResult respond(McpJsonMapper json, Map<String, Object> arguments,
            Function<Map<String, Object>, Map<String, Object>> operation) {
        try {
            Map<String, Object> result = operation.apply(arguments == null ? Map.of() : arguments);
            return CallToolResult.builder().addTextContent(json.writeValueAsString(result)).isError(false).build();
        } catch (BrokerageException e) {
            return CallToolResult.builder().addTextContent(e.getMessage()).isError(true).build();
        } catch (IOException e) {
            throw new IllegalStateException("could not serialize result", e);
        }
    }

    private static String string(Map<String, Object> args, String key) {
        if (args.get(key) instanceof String s) {
            return s;
        }
        throw new BrokerageException(key + " must be a string");
    }

    private static String optionalString(Map<String, Object> args, String key) {
        return args.containsKey(key) ? string(args, key) : null;
    }

    private static long integer(Map<String, Object> args, String key) {
        BigDecimal value = decimal(args, key);
        try {
            return value.longValueExact();
        } catch (ArithmeticException e) {
            throw new BrokerageException(key + " must be an integer");
        }
    }

    private static BigDecimal decimal(Map<String, Object> args, String key) {
        if (args.get(key) instanceof Number n) {
            return new BigDecimal(n.toString());
        }
        throw new BrokerageException(key + " must be a number");
    }

    private static BigDecimal optionalDecimal(Map<String, Object> args, String key) {
        return args.containsKey(key) ? decimal(args, key) : null;
    }

    private static boolean flag(Map<String, Object> args, String key) {
        return Boolean.TRUE.equals(args.get(key));
    }

    private static Map<String, String> stringMap(Map<String, Object> args, String key) {
        if (!(args.get(key) instanceof Map<?, ?> raw)) {
            throw new BrokerageException(key + " must be an object");
        }
        Map<String, String> result = new LinkedHashMap<>();
        raw.forEach((k, v) -> {
            if (!(v instanceof String s)) {
                throw new BrokerageException(key + "." + k + " must be a string");
            }
            result.put(String.valueOf(k), s);
        });
        return result;
    }

    /** Counts down a latch the first time the wrapped stream reports end-of-file or fails. */
    static final class EofSignalingInputStream extends FilterInputStream {
        private final CountDownLatch eof;

        EofSignalingInputStream(InputStream in, CountDownLatch eof) {
            super(in);
            this.eof = eof;
        }

        @Override
        public int read() throws IOException {
            return signalIfEof(guard(super::read));
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return signalIfEof(guard(() -> super.read(b, off, len)));
        }

        private int signalIfEof(int n) {
            if (n < 0) {
                eof.countDown();
            }
            return n;
        }

        private int guard(IoRead read) throws IOException {
            try {
                return read.get();
            } catch (IOException e) {
                eof.countDown();
                throw e;
            }
        }

        @FunctionalInterface
        private interface IoRead {
            int get() throws IOException;
        }
    }
}
