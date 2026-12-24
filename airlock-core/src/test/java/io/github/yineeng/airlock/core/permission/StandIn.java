package io.github.yineeng.airlock.core.permission;

import java.io.IOException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Permissions the test sets, for owners a test cannot be (root, other users, Windows groups). The
 * files and folders themselves are real, so the walk sees real paths and links. Anything not set
 * is a folder root owns with mode 0755, unless {@link #otherwise} says else.
 */
final class StandIn implements Inspector {

    static final Access ROOT_FOLDER = new Access.Posix(0, "root", "root", 0755);

    private final Map<Path, Access> access = new HashMap<>();
    private final Map<Path, IOException> failures = new HashMap<>();
    private final Set<Path> writable = new HashSet<>();
    private Access unset = ROOT_FOLDER;

    /** What anything not set looks like. */
    StandIn otherwise(Access value) {
        unset = value;
        return this;
    }

    StandIn set(Path path, Access value) {
        access.put(key(path), value);
        return this;
    }

    StandIn fail(Path path, IOException failure) {
        failures.put(key(path), failure);
        return this;
    }

    /** Files.isWritable answers yes for this path. */
    StandIn letMeWrite(Path path) {
        writable.add(key(path));
        return this;
    }

    @Override
    public Access access(Path path) throws IOException {
        Path key = key(path);
        if (failures.containsKey(key)) {
            throw failures.get(key);
        }
        return access.getOrDefault(key, unset);
    }

    @Override
    public boolean writable(Path path) {
        return writable.contains(key(path));
    }

    /** The same file under any name: Windows short names (RUNNER~1) included, links not followed. */
    private static Path key(Path path) {
        try {
            return path.toRealPath(LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            return path.toAbsolutePath().normalize();
        }
    }
}
