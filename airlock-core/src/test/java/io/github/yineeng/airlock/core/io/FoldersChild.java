package io.github.yineeng.airlock.core.io;

import java.nio.file.Path;

/** Creates one folder with {@link Folders#create}, in a process started with a chosen umask. */
public final class FoldersChild {

    private FoldersChild() {
    }

    public static void main(String[] args) throws Exception {
        Folders.create(Path.of(args[0]));
    }
}
