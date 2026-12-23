package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.io.LogText;

/**
 * An upstream could not start, or could not do what airlock needs from it before serving, such as
 * listing its tools. The message names the upstream and is safe to print on one line: what the
 * upstream said is escaped.
 */
public final class UpstreamException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    UpstreamException(String serverId, String what, Throwable cause) {
        super("upstream '" + LogText.oneLine(serverId) + "' " + what + ": " + LogText.oneLine(cause.getMessage()),
                cause);
    }
}
