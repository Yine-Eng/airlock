package io.github.yineeng.airlock.mock.brokerage;

/** A business rule violation, reported to the caller as a tool error rather than a protocol error. */
public final class BrokerageException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public BrokerageException(String message) {
        super(message);
    }
}
