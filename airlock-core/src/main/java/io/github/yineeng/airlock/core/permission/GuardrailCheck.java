package io.github.yineeng.airlock.core.permission;

import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Decides whether a guardrail file or folder is safe to use: nobody but its owner, airlock's own
 * user and the trusted accounts may change it, replace it, or (for a folder where new files
 * matter) add to it. Every folder on the way is checked too, links resolved.
 *
 * <p>On Linux and macOS this reads the mode bits, like SSH's StrictModes. Access lists (setfacl
 * on Linux, chmod +a on macOS) are not read: on macOS they do not show in the mode bits at all.
 *
 * <p>On Windows this reads the access list. Deny entries are ignored, which can only make the
 * check stricter. Java reports plain allow and deny entries only and skips any other kind.
 */
public final class GuardrailCheck {

    private final Inspector disk;
    private final Identity identity;

    GuardrailCheck(Inspector disk, Identity identity) {
        this.disk = disk;
        this.identity = identity;
    }

    public static GuardrailCheck forThisMachine() {
        return new GuardrailCheck(new DiskInspector(), Identity.ofThisProcess());
    }

    /** The account airlock runs as. */
    public Who me() {
        return identity.me();
    }

    /** Checks the config, or anything for which the config's owner gets no say. */
    public Finding check(Path path, ItemKind kind) {
        return check(path, kind, Optional.empty());
    }

    /**
     * Checks one item.
     *
     * @param configOwner the config's owner, who may also own an entry directly inside a sticky
     *     folder anyone can write; empty when checking the config itself
     */
    public Finding check(Path path, ItemKind kind, Optional<Who> configOwner) {
        PathWalk walk;
        try {
            walk = PathWalk.of(path);
        } catch (IOException e) {
            return new Finding(path, path, false, List.of("could not follow " + path + ": " + reason(e)),
                    false, Optional.empty(), List.of());
        }
        List<PathWalk.Target> targets = walk.targets(kind);
        Map<Path, Access> read = new HashMap<>();
        List<String> refusals = new ArrayList<>();
        for (PathWalk.Target target : targets) {
            try {
                Access access = disk.access(target.path());
                read.put(target.path(), access);
                refusals.addAll(problems(target, access, walk.missing()));
            } catch (IOException e) {
                refusals.add("could not read the permissions of " + target.path() + ": " + reason(e));
            }
        }
        refusals.addAll(strangersInStickyFolders(walk, read, configOwner));

        Optional<Who> owner = walk.exists() ? Optional.ofNullable(read.get(walk.item())).map(Access::owner) : Optional.empty();
        List<Who> otherOwners = new ArrayList<>();
        for (PathWalk.Target target : targets) {
            Access access = read.get(target.path());
            if (access == null || (walk.exists() && target.path().equals(walk.item()))) {
                continue;
            }
            Who who = access.owner();
            if (!identity.isTrusted(who) && !owner.map(who::equals).orElse(false) && !otherOwners.contains(who)) {
                otherOwners.add(who);
            }
        }
        return new Finding(path, walk.item(), walk.exists(), refusals,
                writableByAirlock(targets, read), owner, otherOwners);
    }

    private List<String> problems(PathWalk.Target target, Access access, Path missing) {
        return switch (access) {
            case Access.Posix posix -> posixProblems(target, posix, missing);
            case Access.Acl acl -> aclProblems(target, acl, missing);
        };
    }

    /**
     * The fix for a folder that must not be changed: a shared sticky folder such as /tmp, or a
     * drive's root, belongs to the system, and chmod or icacls on it could break the machine.
     */
    private static String createFirst(Path missing) {
        return ". Fix: use a folder only you can write, or create " + missing
                + " first, owned by you or airlock's user, with permissions nobody else can change (see the README)";
    }

    private static List<String> posixProblems(PathWalk.Target target, Access.Posix posix, Path missing) {
        if (!posix.shared() || (posix.sticky() && target.role().stickyIsEnough())) {
            return List.of();
        }
        Path path = target.path();
        StringBuilder message = new StringBuilder(path.toString()).append(" can be changed by ");
        message.append(posix.othersCanWrite() ? "any user" : "members of the group " + posix.group());
        message.append(String.format(Locale.ROOT, " (mode %04o)", posix.mode()));
        if (posix.groupCanWrite() && !posix.othersCanWrite()) {
            if (posix.nameless()) {
                message.append("; its owner and group have numbers, not names, so the group cannot be shown to be the owner's own");
            } else {
                message.append("; only a group with its owner's name (").append(posix.user()).append(") counts as the owner's own");
            }
        }
        if (posix.sticky()) {
            message.append("; the sticky bit does not help here, because anyone could add a file");
        }
        if (target.role() == Role.CREATE_IN && posix.sticky()) {
            return List.of(message.append(createFirst(missing)).toString());
        }
        String who = (posix.groupCanWrite() ? "g" : "") + (posix.othersCanWrite() ? "o" : "");
        message.append(". Fix: chmod ").append(who).append("-w '").append(path).append("'");
        return List.of(message.toString());
    }

    private List<String> aclProblems(PathWalk.Target target, Access.Acl acl, Path missing) {
        Path path = target.path();
        boolean driveRoot = path.getParent() == null;
        if (acl.entries().isEmpty()) {
            // Java returns an empty list for a missing access list too, which lets everyone in.
            // A drive's root has nothing to inherit from, so /reset there would leave it empty.
            return List.of(path + " has no access list entries, which on Windows can let anyone change it."
                    + (driveRoot ? " Fix: restore the drive's default permissions; do not run icacls /reset on a drive's root"
                            : " Fix: icacls \"" + path + "\" /reset"));
        }
        Set<AclEntryPermission> counted = rights(target);
        List<String> problems = new ArrayList<>();
        for (AclEntry entry : acl.entries()) {
            Who who = new Who(entry.principal().getName(), entry.principal());
            if (!applies(entry) || allowed(who, acl.owner())) {
                continue;
            }
            if (entry.permissions().isEmpty()) {
                // rights Java cannot name, such as generic ones: what they allow is unknown
                problems.add(path + " has an entry for " + who + " whose rights Java cannot read, so airlock cannot tell"
                        + " what it allows. Fix: remove the entry (see the README)");
                continue;
            }
            Set<AclEntryPermission> hit = EnumSet.copyOf(entry.permissions());
            hit.retainAll(counted);
            if (!hit.isEmpty()) {
                problems.add(path + " lets " + who + " " + words(hit) + (target.role() == Role.CREATE_IN && driveRoot
                        ? createFirst(missing)
                        : ". Fix: remove that entry, or if it is inherited, the one on the folder it comes from (see the README)"));
            }
        }
        return problems;
    }

    /** An allow entry for this file or folder itself. Deny entries can only take rights away. */
    private static boolean applies(AclEntry entry) {
        return entry.type() == AclEntryType.ALLOW && !entry.flags().contains(AclEntryFlag.INHERIT_ONLY);
    }

    private boolean allowed(Who who, Who owner) {
        return who.equals(owner) || who.equals(identity.me()) || identity.isTrusted(who);
    }

    /** The Windows rights that let someone change what the item is, in this role. */
    private static Set<AclEntryPermission> rights(PathWalk.Target target) {
        Set<AclEntryPermission> rights = switch (target.role()) {
            case FILE -> EnumSet.of(AclEntryPermission.WRITE_DATA, AclEntryPermission.APPEND_DATA,
                    AclEntryPermission.DELETE, AclEntryPermission.WRITE_ACL, AclEntryPermission.WRITE_OWNER);
            // adding a file (WRITE_DATA) or a folder (APPEND_DATA) counts directly above the item
            case NEW_FILES, CREATE_IN, PARENT -> EnumSet.of(AclEntryPermission.WRITE_DATA, AclEntryPermission.APPEND_DATA,
                    AclEntryPermission.DELETE_CHILD, AclEntryPermission.DELETE, AclEntryPermission.WRITE_ACL,
                    AclEntryPermission.WRITE_OWNER);
            // higher up, only what replaces something already there
            case ABOVE -> EnumSet.of(AclEntryPermission.DELETE_CHILD, AclEntryPermission.DELETE,
                    AclEntryPermission.WRITE_ACL, AclEntryPermission.WRITE_OWNER);
        };
        if (target.path().getParent() == null) {
            rights.remove(AclEntryPermission.DELETE); // a drive's root cannot be deleted or renamed
        }
        return rights;
    }

    private static String words(Set<AclEntryPermission> rights) {
        return rights.stream()
                .map(right -> right.name().toLowerCase(Locale.ROOT).replace('_', ' '))
                .collect(Collectors.joining(", "));
    }

    /**
     * In a sticky folder anyone can write (like /tmp), anyone could create the next entry first,
     * airlock.approvals for example, and own it. So that entry must belong to root, airlock's user
     * or the config's owner.
     */
    private List<String> strangersInStickyFolders(PathWalk walk, Map<Path, Access> read, Optional<Who> configOwner) {
        List<String> problems = new ArrayList<>();
        for (PathWalk.Lookup lookup : walk.lookups()) {
            if (!(read.get(lookup.folder()) instanceof Access.Posix folder && folder.sticky() && folder.shared())) {
                continue;
            }
            Path entry = lookup.entry();
            if (!Files.exists(entry, LinkOption.NOFOLLOW_LINKS)) {
                continue; // a missing item: its folder is refused already, as one where new files matter
            }
            Who owner;
            try {
                owner = read.containsKey(entry) ? read.get(entry).owner() : disk.access(entry).owner();
            } catch (IOException e) {
                problems.add("could not read the owner of " + entry + ": " + reason(e));
                continue;
            }
            if (identity.isTrusted(owner) || owner.equals(identity.me()) || configOwner.map(owner::equals).orElse(false)) {
                continue;
            }
            problems.add(entry + " belongs to " + owner + ", but it is directly inside " + lookup.folder()
                    + ", where anyone can create files, so " + owner + " could have made it before airlock did."
                    + " Fix: use a folder that only you can write, or have root or airlock's user create it");
        }
        return problems;
    }

    /**
     * Whether airlock's own user could change the item, replace it, or add to it: not only when
     * the system says it may write the item now, but also when it may chmod something on the way
     * (it owns it) or rename something on the way.
     */
    private boolean writableByAirlock(List<PathWalk.Target> targets, Map<Path, Access> read) {
        Who me = identity.me();
        if (identity.isTrusted(me)) {
            return true; // root
        }
        for (PathWalk.Target target : targets) {
            Access access = read.get(target.path());
            if (access == null) {
                continue; // unreadable: refused already
            }
            if (access.owner().equals(me) || canChange(target, access)) {
                return true;
            }
        }
        return false;
    }

    private boolean canChange(PathWalk.Target target, Access access) {
        Path path = target.path();
        return switch (access) {
            // In a sticky folder airlock may add, but not rename what is not its own; a file it
            // owns there is caught as its own above.
            case Access.Posix posix -> disk.writable(path) && (!posix.sticky() || !target.role().stickyIsEnough());
            // Files.isWritable on a Windows folder asks whether files may be added; higher up that is harmless.
            case Access.Acl acl -> (target.role() != Role.ABOVE && disk.writable(path)) || mine(acl, rights(target));
        };
    }

    /** Whether an entry naming airlock's own user grants any of the rights. */
    private boolean mine(Access.Acl acl, Set<AclEntryPermission> rights) {
        for (AclEntry entry : acl.entries()) {
            if (applies(entry) && new Who(entry.principal().getName(), entry.principal()).equals(identity.me())
                    && entry.permissions().stream().anyMatch(rights::contains)) {
                return true;
            }
        }
        return false;
    }

    private static String reason(IOException e) {
        String reason = e instanceof FileSystemException fse ? fse.getReason() : e.getMessage();
        return reason == null ? e.getClass().getSimpleName() : reason;
    }
}
