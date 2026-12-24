package io.github.yineeng.airlock.core.permission;

import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Follows a path one name at a time, the way the system does, and notes every folder a name was
 * looked up in. Whoever can change any of those folders can swap what the path leads to, so they
 * are all checked, including the folders a symbolic link passes through before it is resolved.
 */
final class PathWalk {

    /** The most links followed before giving up, as Linux does. */
    private static final int MAX_LINKS = 40;

    /** A name looked up in a folder: {@code entry} is the folder's child, possibly a link. */
    record Lookup(Path folder, Path entry) {
    }

    /** A file or folder to check, and what it is to the item. */
    record Target(Path path, Role role) {
    }

    private final Path item;
    private final Path missing;
    private final boolean exists;
    private final List<Lookup> lookups;

    private PathWalk(Path item, Path missing, List<Lookup> lookups) {
        this.item = item;
        this.missing = missing;
        this.exists = missing == null;
        this.lookups = List.copyOf(lookups);
    }

    /**
     * Walks the path. When a name is missing, the walk stops there: {@link #item()} is then the
     * deepest folder that exists, the one where the missing file or folder would be created.
     *
     * @throws IOException if a link cannot be read, or links lead round in a loop
     */
    static PathWalk of(Path path) throws IOException {
        Path absolute = path.toAbsolutePath();
        Deque<Path> names = new ArrayDeque<>();
        absolute.forEach(names::add);
        Path current = absolute.getRoot();
        List<Lookup> lookups = new ArrayList<>();
        int links = 0;
        while (!names.isEmpty()) {
            String name = names.removeFirst().toString();
            if (name.equals(".")) {
                continue;
            }
            if (name.equals("..")) {
                // current has its links resolved, so its parent is where ".." really leads
                if (current.getParent() != null) {
                    current = current.getParent();
                }
                continue;
            }
            Path next = current.resolve(name);
            lookups.add(new Lookup(current, next));
            if (!Files.exists(next, LinkOption.NOFOLLOW_LINKS)) {
                return new PathWalk(realFolder(current, lookups), next, lookups);
            }
            if (Files.isSymbolicLink(next)) {
                if (++links > MAX_LINKS) {
                    throw new FileSystemException(absolute.toString(), null, "too many symbolic links");
                }
                // A relative target is relative to the link's folder; resolve keeps an absolute one.
                Path target = current.resolve(Files.readSymbolicLink(next));
                List<Path> targetNames = new ArrayList<>();
                target.forEach(targetNames::add);
                for (int i = targetNames.size() - 1; i >= 0; i--) {
                    names.addFirst(targetNames.get(i));
                }
                current = target.getRoot();
                continue;
            }
            current = next;
        }
        return new PathWalk(realFolder(current, lookups), null, lookups);
    }

    /**
     * Windows junctions are folders to Java, not links, so the walk above goes through them. The
     * system's own answer catches them: the folders on the real path are looked up as well.
     */
    private static Path realFolder(Path current, List<Lookup> lookups) throws IOException {
        Path real = current.toRealPath();
        for (Path child = real; child.getParent() != null; child = child.getParent()) {
            Lookup lookup = new Lookup(child.getParent(), child);
            if (!lookups.contains(lookup)) {
                lookups.add(lookup);
            }
        }
        return real;
    }

    /** The item with every link resolved, or the deepest existing folder when it is missing. */
    Path item() {
        return item;
    }

    boolean exists() {
        return exists;
    }

    /** The first name on the path that does not exist, or null when the item exists. */
    Path missing() {
        return missing;
    }

    List<Lookup> lookups() {
        return lookups;
    }

    /**
     * Everything to check, folders from the top down and then the item: each looked-up folder
     * once, with the strictest role it has.
     */
    List<Target> targets(ItemKind kind) {
        Map<Path, Role> roles = new LinkedHashMap<>();
        for (Lookup lookup : lookups) {
            roles.merge(lookup.folder(), Role.ABOVE, Role::stricter);
        }
        if (exists) {
            if (item.getParent() != null) {
                roles.merge(item.getParent(), Role.PARENT, Role::stricter);
            }
            roles.remove(item);
            roles.put(item, kind == ItemKind.FILE ? Role.FILE : Role.NEW_FILES);
        } else {
            // the missing file or folder would be created here, so a new file here matters
            roles.remove(item);
            roles.put(item, Role.CREATE_IN);
        }
        List<Target> targets = new ArrayList<>();
        roles.forEach((path, role) -> targets.add(new Target(path, role)));
        return targets;
    }
}
