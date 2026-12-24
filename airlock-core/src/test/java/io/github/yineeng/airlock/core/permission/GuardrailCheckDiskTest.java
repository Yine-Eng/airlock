package io.github.yineeng.airlock.core.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The real check on real files, as the user running the tests.
 *
 * <p>The folders above the test's own are whatever the machine has: a sandbox tool, for one, can
 * give its own accounts the right to delete in the temporary folder, which airlock rightly
 * refuses. So each test works in a folder only its owner and the trusted accounts may change, and
 * looks only at what the check says about that folder and what is in it. The stand-in tests cover
 * the folders above.
 */
class GuardrailCheckDiskTest {

    private static final boolean UNIX = FileSystems.getDefault().supportedFileAttributeViews().contains("unix");

    @TempDir
    Path temp;

    private Path dir;
    private final GuardrailCheck check = GuardrailCheck.forThisMachine();

    @BeforeEach
    void makePrivateFolder() throws IOException {
        dir = Files.createDirectory(temp.resolve("private")).toRealPath();
        if (UNIX) {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
            return;
        }
        // its own entries only, none inherited from the temporary folder; new files inherit these
        AclFileAttributeView view = Files.getFileAttributeView(dir, AclFileAttributeView.class);
        UserPrincipalLookupService lookup = FileSystems.getDefault().getUserPrincipalLookupService();
        List<AclEntry> entries = new ArrayList<>();
        for (UserPrincipal who : List.of(view.getOwner(), lookup.lookupPrincipalByName("NT AUTHORITY\\SYSTEM"),
                lookup.lookupPrincipalByName("BUILTIN\\Administrators"))) {
            entries.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(who)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build());
        }
        view.setAcl(entries);
    }

    /** What the check says about the test's folder and what is in it. */
    private List<String> refusals(Path path, ItemKind kind) {
        return check.check(path, kind).refusals().stream().filter(refusal -> refusal.contains(dir.toString())).toList();
    }

    @Test
    void aFileOfMyOwnInAPrivateFolderIsAcceptedAndWritable() throws IOException {
        Path policy = Files.writeString(dir.resolve("policy.yaml"), "x");

        Finding finding = check.check(policy, ItemKind.FILE);

        assertThat(refusals(policy, ItemKind.FILE)).isEmpty();
        assertThat(finding.owner()).isPresent();
        assertThat(finding.writableByAirlock()).isTrue();
    }

    /** Item 1b: Files.isWritable says no, but the owner can make it writable again. */
    @Test
    void aReadOnlyFileOfMyOwnIsStillWritableByAirlock() throws IOException {
        Path policy = Files.writeString(dir.resolve("policy.yaml"), "x");
        if (UNIX) {
            Files.setPosixFilePermissions(policy, PosixFilePermissions.fromString("r--r--r--"));
        } else {
            Files.getFileAttributeView(policy, DosFileAttributeView.class).setReadOnly(true);
        }
        assumeTrue(!Files.isWritable(policy), "not running as root");

        assertThat(check.check(policy, ItemKind.FILE).writableByAirlock()).isTrue();
    }

    @Test
    void onLinuxAndMacosAFileAnyUserCanWriteIsRefused() throws IOException {
        assumeTrue(UNIX, "Linux or macOS");
        Path policy = Files.writeString(dir.resolve("policy.yaml"), "x");
        Files.setPosixFilePermissions(policy, PosixFilePermissions.fromString("rw-rw-rw-"));

        assertThat(refusals(policy, ItemKind.FILE)).singleElement().asString()
                .contains("any user", "chmod o-w");
    }

    /** Item 2, for real: chmod 1777 on a folder of my own. */
    @Test
    void onLinuxAndMacosASharedStickyFolderIsAcceptedAboveAFileButNotAsTheDecisionsFolder() throws IOException {
        assumeTrue(UNIX, "Linux or macOS");
        Path shared = Files.createDirectory(dir.resolve("shared"));
        Files.setAttribute(shared, "unix:mode", 01777);
        Path policy = Files.writeString(shared.resolve("policy.yaml"), "x");

        assertThat(refusals(policy, ItemKind.FILE)).isEmpty();
        assertThat(refusals(shared, ItemKind.FOLDER)).singleElement().asString()
                .contains("sticky bit does not help");
    }

    @Test
    void onLinuxAndMacosALinkIntoAFolderAnyUserCanWriteIsRefused() throws IOException {
        assumeTrue(UNIX, "Linux or macOS");
        Path open = Files.createDirectory(dir.resolve("open"));
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        Path policy = Files.writeString(open.resolve("policy.yaml"), "x");
        Path link = Files.createSymbolicLink(dir.resolve("policy.yaml"), policy);

        assertThat(refusals(link, ItemKind.FILE)).singleElement().asString()
                .startsWith(open.toRealPath() + " can be changed by any user");
    }

    @Test
    void onWindowsAnEntryLettingUsersWriteIsRefusedAndADenyEntryIsNot() throws IOException {
        assumeTrue(!UNIX, "Windows");
        Path policy = Files.writeString(dir.resolve("policy.yaml"), "x");
        UserPrincipal users = FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("BUILTIN\\Users");
        AclFileAttributeView view = Files.getFileAttributeView(policy, AclFileAttributeView.class);
        List<AclEntry> original = view.getAcl();

        view.setAcl(with(original, AclEntryType.DENY, users));
        assertThat(refusals(policy, ItemKind.FILE)).isEmpty();

        view.setAcl(with(original, AclEntryType.ALLOW, users));
        assertThat(refusals(policy, ItemKind.FILE)).singleElement().asString()
                .contains("lets BUILTIN\\Users write data");
    }

    /** Item 6a, for real. The owner may always change the access list, so it can be put back. */
    @Test
    void onWindowsAFileWithAnEmptyAccessListIsRefused() throws IOException {
        assumeTrue(!UNIX, "Windows");
        Path policy = Files.writeString(dir.resolve("policy.yaml"), "x");
        AclFileAttributeView view = Files.getFileAttributeView(policy, AclFileAttributeView.class);
        List<AclEntry> original = view.getAcl();
        try {
            view.setAcl(List.of());

            assertThat(refusals(policy, ItemKind.FILE)).singleElement().asString()
                    .contains("no access list entries");
        } finally {
            view.setAcl(original);
        }
    }

    private static List<AclEntry> with(List<AclEntry> acl, AclEntryType type, UserPrincipal who) {
        List<AclEntry> entries = new ArrayList<>(acl);
        entries.addFirst(AclEntry.newBuilder().setType(type).setPrincipal(who)
                .setPermissions(EnumSet.of(AclEntryPermission.WRITE_DATA)).build());
        return entries;
    }
}
