package io.github.yineeng.airlock.proxy;

import java.nio.file.Files;
import java.nio.file.Path;

/** An "upstream" that only leaves a file behind, so a test can tell whether airlock started it. */
public final class MarkerUpstream {

    private MarkerUpstream() {
    }

    public static void main(String[] args) throws Exception {
        Files.writeString(Path.of(args[0]), "started");
    }
}
