package io.github.yineeng.airlock.proxy.log;

import org.slf4j.ILoggerFactory;
import org.slf4j.IMarkerFactory;
import org.slf4j.helpers.BasicMarkerFactory;
import org.slf4j.helpers.NOPMDCAdapter;
import org.slf4j.spi.MDCAdapter;
import org.slf4j.spi.SLF4JServiceProvider;

/**
 * airlock's SLF4J backend, found through {@code META-INF/services}. The libraries airlock uses (the
 * MCP SDK above all) log through SLF4J, and their messages can quote what an upstream server sent;
 * this backend escapes every record before it reaches airlock's log. See ADR 0012.
 */
public final class AirlockLogProvider implements SLF4JServiceProvider {

    private final AirlockLoggerFactory loggerFactory = new AirlockLoggerFactory();
    private final IMarkerFactory markerFactory = new BasicMarkerFactory();
    private final MDCAdapter mdcAdapter = new NOPMDCAdapter();

    @Override
    public ILoggerFactory getLoggerFactory() {
        return loggerFactory;
    }

    @Override
    public IMarkerFactory getMarkerFactory() {
        return markerFactory;
    }

    @Override
    public MDCAdapter getMDCAdapter() {
        return mdcAdapter;
    }

    @Override
    public String getRequestedApiVersion() {
        return "2.0.99";
    }

    @Override
    public void initialize() {
        // Nothing to set up: there are no settings.
    }
}
