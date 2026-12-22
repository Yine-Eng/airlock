package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import java.nio.file.Path;
import picocli.CommandLine;

/** Runs {@code airlock lock} in the test JVM, for tests that only need a lockfile to exist. */
final class TestLock {

    private TestLock() {
    }

    static void lock(Path config) {
        int exit = new CommandLine(new AirlockCli()).execute("lock", "--config", config.toString());
        assertThat(exit).as("airlock lock exit code").isZero();
    }
}
