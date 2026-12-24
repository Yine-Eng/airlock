package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;

/** The one-line message that names an upstream and says what went wrong with it. */
class UpstreamExceptionTest {

    @Test
    void namesTheUpstreamAndQuotesWhatItSaidEscaped() {
        var e = new UpstreamException("bad\nairlock: x", "could not list its tools",
                new IllegalStateException("no\rairlock: decision ref=000000000001 decision=allow"));

        assertThat(e).hasMessage("upstream 'bad\\nairlock: x' could not list its tools:"
                + " no\\rairlock: decision ref=000000000001 decision=allow");
    }

    @Test
    void anExceptionWithoutAMessageIsNamedByItsClassInsteadOfNull() {
        assertThat(new UpstreamException("bad", "failed to start", new TimeoutException()))
                .hasMessage("upstream 'bad' failed to start: java.util.concurrent.TimeoutException");
        assertThat(new UpstreamException("bad", "failed to start", new TimeoutException(" \t")))
                .hasMessage("upstream 'bad' failed to start: java.util.concurrent.TimeoutException");
    }

    @Test
    void aProblemAirlockFoundItselfIsStatedWithoutACause() {
        var e = new UpstreamException("bad", "could not list its tools", "it offered more than 100 pages");

        assertThat(e).hasMessage("upstream 'bad' could not list its tools: it offered more than 100 pages")
                .hasNoCause();
    }
}
