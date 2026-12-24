package io.github.yineeng.airlock.core.permission;

import com.sun.security.auth.module.UnixSystem;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The account airlock runs as, and the accounts trusted to change any file: root on Linux and
 * macOS; on Windows SYSTEM, Administrators and TrustedInstaller.
 */
record Identity(Who me, List<Who> trusted) {

    /** Rights that change a folder or what is in it. */
    static final Set<AclEntryPermission> WRITE_RIGHTS = EnumSet.of(
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.APPEND_DATA,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.DELETE,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER);

    /** The English names, used as well when they resolve. */
    private static final List<String> WINDOWS_NAMES =
            List.of("NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators", "NT SERVICE\\TrustedInstaller");

    Identity {
        Objects.requireNonNull(me, "me");
        trusted = List.copyOf(trusted);
    }

    static Identity ofThisProcess() {
        String name = System.getProperty("user.name");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("unix")) {
            int uid = Math.toIntExact(new UnixSystem().getUid());
            return new Identity(new Who(name, uid), List.of(new Who("root", 0)));
        }
        UserPrincipalLookupService lookup = FileSystems.getDefault().getUserPrincipalLookupService();
        return new Identity(windowsUser(lookup, ProcessHandle.current().info().user(), name), trustedOnWindows(lookup));
    }

    /**
     * airlock's own Windows account. A bare name can find the wrong account: "sampson" on a
     * computer called SAMPSON finds the computer. So the process's own account name, with its domain, comes first,
     * and the bare name only when that is unknown or does not resolve. When neither resolves,
     * nothing counts as airlock's own, and its entries are refused like anyone else's.
     */
    static Who windowsUser(UserPrincipalLookupService lookup, Optional<String> processUser, String userName) {
        for (String name : processUser.isPresent() ? List.of(processUser.get(), userName) : List.of(userName)) {
            try {
                UserPrincipal principal = lookup.lookupPrincipalByName(name);
                return new Who(principal.getName(), principal);
            } catch (IOException e) {
                // try the next name
            }
        }
        return Who.unknown(userName);
    }

    boolean isTrusted(Who who) {
        return trusted.contains(who);
    }

    /**
     * Account names change with the system's language ("VORDEFINIERT\Administratoren" in German),
     * so the trusted accounts are read from System32 instead: its owner, and every account its
     * access list lets change it. Only those accounts can already replace the system itself. The
     * English names are added when they resolve, in case System32 cannot be read.
     */
    private static List<Who> trustedOnWindows(UserPrincipalLookupService lookup) {
        List<Who> trusted = new ArrayList<>();
        String root = System.getenv("SystemRoot");
        Path system32 = Path.of(root == null || root.isBlank() ? "C:\\Windows" : root, "System32");
        AclFileAttributeView view = Files.getFileAttributeView(system32, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view != null) {
            try {
                trusted.addAll(trustedIn(new Access.Acl(view.getOwner(), view.getAcl())));
            } catch (IOException e) {
                // fall back on the English names below
            }
        }
        for (String name : WINDOWS_NAMES) {
            try {
                UserPrincipal principal = lookup.lookupPrincipalByName(name);
                Who who = new Who(principal.getName(), principal);
                if (!trusted.contains(who)) {
                    trusted.add(who);
                }
            } catch (IOException e) {
                // another language: System32 gave the accounts already
            }
        }
        return trusted;
    }

    /** The owner, and every account an entry that applies to the folder itself lets change it. */
    static List<Who> trustedIn(Access.Acl system32) {
        List<Who> trusted = new ArrayList<>();
        trusted.add(system32.owner());
        for (AclEntry entry : system32.entries()) {
            if (entry.type() != AclEntryType.ALLOW || entry.flags().contains(AclEntryFlag.INHERIT_ONLY)) {
                continue;
            }
            if (entry.permissions().stream().anyMatch(WRITE_RIGHTS::contains)) {
                Who who = new Who(entry.principal().getName(), entry.principal());
                if (!trusted.contains(who)) {
                    trusted.add(who);
                }
            }
        }
        return trusted;
    }
}
