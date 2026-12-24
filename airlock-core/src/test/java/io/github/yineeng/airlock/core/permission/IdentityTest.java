package io.github.yineeng.airlock.core.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IdentityTest {

    private record Account(String getName) implements UserPrincipal {
    }

    private static AclEntry entry(AclEntryType type, UserPrincipal who, Set<AclEntryFlag> flags, Set<AclEntryPermission> rights) {
        return AclEntry.newBuilder().setType(type).setPrincipal(who).setFlags(flags).setPermissions(rights).build();
    }

    private static Who who(UserPrincipal principal) {
        return new Who(principal.getName(), principal);
    }

    /** Item 6f: the trusted accounts come from System32's access list, whatever they are called. */
    @Test
    void system32sOwnerAndEveryAccountThatMayChangeItAreTrusted() {
        UserPrincipal installer = new Account("NT SERVICE\\TrustedInstaller");
        UserPrincipal system = new Account("NT-AUTORITÄT\\SYSTEM");
        UserPrincipal admins = new Account("VORDEFINIERT\\Administratoren");
        UserPrincipal users = new Account("VORDEFINIERT\\Benutzer");
        UserPrincipal creator = new Account("ERSTELLER-BESITZER");
        UserPrincipal guest = new Account("HOST\\guest");
        Access.Acl system32 = new Access.Acl(installer, List.of(
                entry(AclEntryType.ALLOW, installer, Set.of(), EnumSet.allOf(AclEntryPermission.class)),
                entry(AclEntryType.ALLOW, system, Set.of(), EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.WRITE_DATA, AclEntryPermission.DELETE)),
                entry(AclEntryType.ALLOW, admins, Set.of(), EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.APPEND_DATA)),
                // read only: not trusted
                entry(AclEntryType.ALLOW, users, Set.of(), EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.EXECUTE)),
                // for what is created inside later, not System32 itself: not trusted
                entry(AclEntryType.ALLOW, creator, Set.of(AclEntryFlag.INHERIT_ONLY), EnumSet.allOf(AclEntryPermission.class)),
                // a deny entry gives nothing
                entry(AclEntryType.DENY, guest, Set.of(), EnumSet.allOf(AclEntryPermission.class))));

        assertThat(Identity.trustedIn(system32)).containsExactly(who(installer), who(system), who(admins));
    }

    @Test
    void onLinuxAndMacosAirlockIsTheUserThatOwnsTheFilesItCreatesAndRootIsTrusted(@TempDir Path dir) throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"), "Linux or macOS");
        Path file = Files.writeString(dir.resolve("mine"), "x");

        Identity identity = Identity.ofThisProcess();

        assertThat(identity.me().id()).isEqualTo(Files.getAttribute(file, "unix:uid", LinkOption.NOFOLLOW_LINKS));
        assertThat(identity.trusted()).containsExactly(new Who("root", 0));
    }

    /** On this machine and on CI the names are English, so both ways must find the same accounts. */
    @Test
    void onWindowsSystem32AndTheEnglishNamesAgree() throws IOException {
        assumeFalse(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"), "Windows");
        var lookup = FileSystems.getDefault().getUserPrincipalLookupService();
        Path system32 = Path.of(System.getenv("SystemRoot"), "System32");
        var view = Files.getFileAttributeView(system32, java.nio.file.attribute.AclFileAttributeView.class);
        List<Who> fromSystem32 = Identity.trustedIn(new Access.Acl(view.getOwner(), view.getAcl()));

        List<Who> trusted = Identity.ofThisProcess().trusted();

        assertThat(fromSystem32).containsExactlyInAnyOrder(
                who(lookup.lookupPrincipalByName("NT AUTHORITY\\SYSTEM")),
                who(lookup.lookupPrincipalByName("BUILTIN\\Administrators")),
                who(lookup.lookupPrincipalByName("NT SERVICE\\TrustedInstaller")));
        assertThat(trusted).containsExactlyInAnyOrderElementsOf(fromSystem32);
        assertThat(trusted).doesNotContain(who(lookup.lookupPrincipalByName("BUILTIN\\Users")));
    }
}
