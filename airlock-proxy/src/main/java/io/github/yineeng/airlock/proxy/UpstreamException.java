package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.io.LogText;

/**
 * An upstream could not start, or could not do what airlock needs from it before serving, such as
 * listing its tools. The message names the upstream and is safe to print on one line: what the
 * upstream said is escaped.
 */
public final class UpstreamException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** The upstream failed with {@code cause}; its message, or its class if it has none, says why. */
    UpstreamException(String serverId, String what, Throwable cause) {
        super(message(serverId, what, describe(cause)), cause);
    }

    /** airlock found the problem itself, as {@code detail} says. */
    UpstreamException(String serverId, String what, String detail) {
        super(message(serverId, what, detail));
    }

    private static String message(String serverId, String what, String detail) {
        return "upstream '" + LogText.oneLine(serverId) + "' " + what + ": " + LogText.oneLine(detail);
    }

    private static String describe(Throwable cause) {
        String message = cause.getMessage();
        return message == null || message.isBlank() ? cause.getClass().getName() : message;
    }
}
