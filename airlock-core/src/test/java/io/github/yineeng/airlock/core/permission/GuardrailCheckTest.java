package io.github.yineeng.airlock.core.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The rules, with stand-in owners and permissions on real paths. The same rules run on every
 * system: Linux mode bits and Windows access lists are both tested everywhere.
 */
class GuardrailCheckTest {

    private static final Who ME = new Who("airlock", 1000);
    private static final Who ALICE = new Who("alice", 1001);

    @TempDir
    Path temp;

    /** The temporary folder with every link and short name resolved, as the walk sees it. */
    private Path dir;
    private final StandIn disk = new StandIn();

    @BeforeEach
    void resolveTemp() throws IOException {
        dir = temp.toRealPath();
    }

    private Finding check(Path path, ItemKind kind) {
        return new GuardrailCheck(disk, new Identity(ME, List.of(new Who("root", 0)))).check(path, kind);
    }

    private Finding check(Path path, ItemKind kind, Who configOwner) {
        return new GuardrailCheck(disk, new Identity(ME, List.of(new Who("root", 0)))).check(path, kind, Optional.of(configOwner));
    }

    private static Access.Posix root(int mode) {
        return new Access.Posix(0, "root", "root", mode);
    }

    private static Access.Posix airlock(int mode) {
        return new Access.Posix(1000, "airlock", "airlock", mode);
    }

    private static Access.Posix alice(int mode) {
        return new Access.Posix(1001, "alice", "alice", mode);
    }

    private static Access.Posix mallory(int mode) {
        return new Access.Posix(1002, "mallory", "mallory", mode);
    }

    private Path file(String name) throws IOException {
        Path file = dir.resolve(name);
        Files.createDirectories(file.getParent());
        return Files.writeString(file, "x");
    }

    private Path folder(String name) throws IOException {
        return Files.createDirectories(dir.resolve(name));
    }

    /** False where links need a privilege the test lacks (Windows without developer mode). */
    static boolean symbolicLink(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
            return true;
        } catch (IOException | UnsupportedOperationException e) {
            return false;
        }
    }

    /**
     * Item 1: Files.isWritable(file) is not the whole answer. airlock's user can also replace a
     * file in a folder it owns, chmod a file it owns, or rename a folder anywhere up the chain.
     */
    @Nested
    class WritableByAirlock {

        @Test
        void aRootOwnedFileInAFolderAirlockOwnsCanBeReplaced() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy.getParent(), airlock(0755)).set(policy, root(0644)).letMeWrite(policy.getParent());

            Finding finding = check(policy, ItemKind.FILE);

            assertThat(finding.refused()).isFalse();
            assertThat(finding.writableByAirlock()).isTrue();
        }

        @Test
        void aReadOnlyFileAirlockOwnsCanBeMadeWritable() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, airlock(0444));

            assertThat(check(policy, ItemKind.FILE).writableByAirlock()).isTrue();
        }

        /** Owning a folder two levels up is enough: chmod it, then rename the folder below away. */
        @Test
        void aFolderAirlockOwnsHigherUpCountsToo() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), airlock(0555))
                    .set(policy.getParent(), root(0755))
                    .set(policy, root(0644));

            assertThat(check(policy, ItemKind.FILE).writableByAirlock()).isTrue();
        }

        @Test
        void aWritableFolderHigherUpCountsWhenItIsNotSticky() throws IOException {
            // alice's private group, which airlock happens to be in: accepted, but airlock can rename guardrails/
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), alice(0775)).letMeWrite(dir.resolve("srv"))
                    .set(policy.getParent(), root(0755))
                    .set(policy, root(0644));

            Finding finding = check(policy, ItemKind.FILE);

            assertThat(finding.refused()).isFalse();
            assertThat(finding.writableByAirlock()).isTrue();
        }

        @Test
        void aWritableStickyFolderHigherUpDoesNotCount() throws IOException {
            // airlock may add to it, but may not rename or delete what root owns there
            Path policy = file("shared/guardrails/policy.yaml");
            disk.set(dir.resolve("shared"), root(01777)).letMeWrite(dir.resolve("shared"))
                    .set(policy.getParent(), root(0755))
                    .set(policy, root(0644));

            Finding finding = check(policy, ItemKind.FILE);

            assertThat(finding.refused()).isFalse();
            assertThat(finding.writableByAirlock()).isFalse();
        }

        @Test
        void aDecisionsFolderAirlockCanAddToCounts() throws IOException {
            Path decisions = folder("airlock.approvals/decisions");
            disk.set(decisions, root(0755)).letMeWrite(decisions);

            assertThat(check(decisions, ItemKind.FOLDER).writableByAirlock()).isTrue();
        }

        @Test
        void aDecisionsFolderInsideAFolderAirlockOwnsCounts() throws IOException {
            Path decisions = folder("airlock.approvals/decisions");
            disk.set(decisions.getParent(), airlock(0755)).set(decisions, root(0755));

            assertThat(check(decisions, ItemKind.FOLDER).writableByAirlock()).isTrue();
        }

        @Test
        void aMissingFolderCountsWhenAirlockCanCreateIt() throws IOException {
            Path audit = dir.resolve("airlock.audit");
            disk.set(dir, root(0755)).letMeWrite(dir);

            Finding finding = check(audit, ItemKind.FOLDER);

            assertThat(finding.exists()).isFalse();
            assertThat(finding.writableByAirlock()).isTrue();
        }

        @Test
        void nothingAirlockCanChangeIsNotWritable() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(policy, root(0644));

            assertThat(check(policy, ItemKind.FILE).writableByAirlock()).isFalse();
        }

        @Test
        void rootCanChangeEverything() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, root(0644));
            Who root = new Who("root", 0);

            Finding finding = new GuardrailCheck(disk, new Identity(root, List.of(root))).check(policy, ItemKind.FILE);

            assertThat(finding.writableByAirlock()).isTrue();
        }

        @Test
        void onWindowsAnEntryForAirlockWithAReplaceRightHigherUpCounts() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), acl(SYSTEM, allow(AIRLOCK, AclEntryPermission.DELETE_CHILD)))
                    .set(policy.getParent(), acl(SYSTEM))
                    .set(policy, acl(SYSTEM));

            Finding finding = windowsCheck(policy, ItemKind.FILE);

            assertThat(finding.refused()).isFalse();
            assertThat(finding.writableByAirlock()).isTrue();
        }

        @Test
        void onWindowsOwningAFolderHigherUpCounts() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), acl(AIRLOCK))
                    .set(policy.getParent(), acl(SYSTEM))
                    .set(policy, acl(SYSTEM));

            assertThat(windowsCheck(policy, ItemKind.FILE).writableByAirlock()).isTrue();
        }

        @Test
        void onWindowsAnAddRightHigherUpDoesNotCount() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), acl(SYSTEM, allow(AIRLOCK, AclEntryPermission.WRITE_DATA, AclEntryPermission.APPEND_DATA)))
                    .set(policy.getParent(), acl(SYSTEM))
                    .set(policy, acl(SYSTEM));

            assertThat(windowsCheck(policy, ItemKind.FILE).writableByAirlock()).isFalse();
        }
    }

    @Nested
    class ModeBits {

        @Test
        void aFileOnlyItsOwnerCanWriteIsAccepted() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, alice(0644));

            Finding finding = check(policy, ItemKind.FILE);

            assertThat(finding.refusals()).isEmpty();
            assertThat(finding.owner()).contains(ALICE);
        }

        @Test
        void aFileAnyUserCanWriteIsRefusedWithTheFix() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, alice(0666));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains(policy.toString(), "any user", "0666", "chmod o-w '" + policy + "'");
        }

        /** Ubuntu and Debian give each user a group of their own name. */
        @Test
        void aGroupWithItsOwnersNameMayWrite() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, alice(0664));

            assertThat(check(policy, ItemKind.FILE).refusals()).isEmpty();
        }

        /** A user and group with no names show as numbers; equal numbers prove nothing. */
        @Test
        void anOwnerAndGroupWithTheSameNumberAreNotAPrivateGroup() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, new Access.Posix(2000, "2000", "2000", 0664));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains("members of the group 2000", "numbers, not names", "chmod g-w");
        }

        @Test
        void anyOtherGroupMayNotWrite() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, new Access.Posix(1001, "alice", "staff", 0664));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains("members of the group staff", "(alice)", "chmod g-w");
        }

        @Test
        void aFolderAnyUserCanWriteHigherUpIsRefused() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(dir.resolve("srv"), root(0777)).set(policy, alice(0644));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith(dir.resolve("srv") + " can be changed by any user");
        }

        /** Every folder up to the root counts, not only the ones near the file. */
        @Test
        void theDriveRootCountsToo() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(dir.getRoot(), root(0777)).set(policy, alice(0644));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith(dir.getRoot() + " can be changed");
        }

        @Test
        void theSeparateUserSetupFromTheReadmeIsAccepted() throws IOException {
            // /srv/airlock owned by the person, airlock running as its own user that cannot write there
            Path config = file("srv/airlock/airlock.yaml");
            Path policy = file("srv/airlock/policy.yaml");
            Path audit = folder("srv/airlock/airlock.audit");
            disk.set(config.getParent(), alice(0755)).set(config, alice(0644)).set(policy, alice(0644))
                    .set(audit, airlock(0755)).letMeWrite(audit);

            assertThat(check(config, ItemKind.FILE).refusals()).isEmpty();
            assertThat(check(config, ItemKind.FILE).writableByAirlock()).isFalse();
            assertThat(check(policy, ItemKind.FILE, ALICE).refusals()).isEmpty();
            assertThat(check(audit, ItemKind.FOLDER, ALICE).refusals()).isEmpty();
        }
    }

    /** Item 2: sticky helps only where nothing new matters, the folders above an item. */
    @Nested
    class Sticky {

        @Test
        void aStickyFolderAnyoneCanWriteIsAcceptedAboveAFile() throws IOException {
            Path policy = file("shared/policy.yaml");
            disk.set(policy.getParent(), root(01777)).set(policy, airlock(0644));

            assertThat(check(policy, ItemKind.FILE).refusals()).isEmpty();
        }

        @Test
        void aStickyFolderAnyoneCanWriteIsAcceptedHigherUp() throws IOException {
            Path decisions = folder("shared/airlock.approvals/decisions");
            disk.set(dir.resolve("shared"), root(01777))
                    .set(decisions.getParent(), alice(0755)).set(decisions, alice(0755));

            assertThat(check(decisions, ItemKind.FOLDER, ALICE).refusals()).isEmpty();
        }

        @Test
        void aStickyDecisionsFolderIsRefusedBecauseAnyoneCouldAddAnApproval() throws IOException {
            Path decisions = folder("airlock.approvals/decisions");
            disk.set(decisions, alice(01777));

            assertThat(check(decisions, ItemKind.FOLDER, ALICE).refusals()).singleElement().asString()
                    .contains("any user", "sticky bit does not help", "chmod o-w");
        }

        @Test
        void aStickyAuditFolderIsRefused() throws IOException {
            Path audit = folder("airlock.audit");
            disk.set(audit, airlock(01777));

            assertThat(check(audit, ItemKind.FOLDER).refused()).isTrue();
        }

        @Test
        void aStickyGroupWritableDecisionsFolderIsRefused() throws IOException {
            Path decisions = folder("airlock.approvals/decisions");
            disk.set(decisions, new Access.Posix(1001, "alice", "staff", 01775));

            assertThat(check(decisions, ItemKind.FOLDER, ALICE).refused()).isTrue();
        }

        /** Before the first start: the folder that would hold the new audit folder is a /tmp. */
        @Test
        void aMissingFolderIsRefusedWhenItWouldBeCreatedInAStickyFolder() throws IOException {
            Path shared = folder("shared");
            disk.set(shared, root(01777));

            Finding finding = check(shared.resolve("airlock.audit"), ItemKind.FOLDER);

            assertThat(finding.exists()).isFalse();
            assertThat(finding.resolved()).isEqualTo(shared);
            assertThat(finding.refusals()).singleElement().asString().startsWith(shared + " can be changed by any user");
        }

        /** chmod o-w /tmp, run as root, would break the machine: the fix is to create the folder first. */
        @Test
        void theFixForASharedStickyFolderIsNeverToChmodIt() throws IOException {
            Path shared = folder("shared");
            disk.set(shared, root(01777));

            assertThat(check(shared.resolve("airlock.audit/more"), ItemKind.FOLDER).refusals()).singleElement().asString()
                    .doesNotContain("chmod")
                    .contains("use a folder only you can write", "create " + shared.resolve("airlock.audit") + " first");
        }

        /** The decisions or audit folder itself is airlock's, not the system's: chmod is the fix there. */
        @Test
        void theFixForASharedStickyFolderThatIsTheItemIsChmod() throws IOException {
            Path audit = folder("airlock.audit");
            disk.set(audit, airlock(01777));

            assertThat(check(audit, ItemKind.FOLDER).refusals()).singleElement().asString()
                    .contains("chmod o-w '" + audit + "'");
        }

        @Test
        void aMissingFolderIsAcceptedInAFolderNobodyElseCanWrite() throws IOException {
            Path srv = folder("srv");
            disk.set(srv, alice(0755));

            assertThat(check(srv.resolve("airlock.audit"), ItemKind.FOLDER, ALICE).refusals()).isEmpty();
        }
    }

    /** Item 3: in a sticky folder anyone can write, anyone could create the next entry first. */
    @Nested
    class OwnerInsideASharedStickyFolder {

        @Test
        void anEntryAStrangerCreatedFirstIsRefused() throws IOException {
            Path decisions = folder("tmp/airlock.approvals/decisions");
            Path approvals = decisions.getParent();
            disk.set(dir.resolve("tmp"), root(01777)).set(approvals, mallory(0755)).set(decisions, mallory(0755));

            assertThat(check(decisions, ItemKind.FOLDER, ALICE).refusals()).singleElement().asString()
                    .contains(approvals + " belongs to mallory", "directly inside " + dir.resolve("tmp"));
        }

        @Test
        void anEntryTheConfigsOwnerOwnsIsAccepted() throws IOException {
            Path decisions = folder("tmp/airlock.approvals/decisions");
            disk.set(dir.resolve("tmp"), root(01777)).set(decisions.getParent(), alice(0755)).set(decisions, alice(0755));

            assertThat(check(decisions, ItemKind.FOLDER, ALICE).refusals()).isEmpty();
        }

        @Test
        void anEntryAirlocksUserOwnsIsAccepted() throws IOException {
            Path audit = folder("tmp/airlock.audit");
            disk.set(dir.resolve("tmp"), root(01777)).set(audit, airlock(0755));

            assertThat(check(audit, ItemKind.FOLDER, ALICE).refusals()).isEmpty();
        }

        @Test
        void anEntryRootOwnsIsAccepted() throws IOException {
            Path policy = file("tmp/policy.yaml");
            disk.set(dir.resolve("tmp"), root(01777)).set(policy, root(0644));

            assertThat(check(policy, ItemKind.FILE, ALICE).refusals()).isEmpty();
        }

        /** For the config itself there is no config owner to vouch for it. */
        @Test
        void aConfigDirectlyInsideIsAcceptedOnlyFromRootOrAirlocksUser() throws IOException {
            Path config = file("tmp/airlock.yaml");
            disk.set(dir.resolve("tmp"), root(01777)).set(config, alice(0644));

            assertThat(check(config, ItemKind.FILE).refusals()).singleElement().asString().contains("belongs to alice");
        }

        /** The rule is about the entry directly inside the shared folder, not the ones below it. */
        @Test
        void entriesFurtherDownMayHaveAnyOwner() throws IOException {
            Path policy = file("tmp/airlock/guardrails/policy.yaml");
            disk.set(dir.resolve("tmp"), root(01777)).set(dir.resolve("tmp/airlock"), alice(0755))
                    .set(policy.getParent(), mallory(0755)).set(policy, mallory(0644));

            assertThat(check(policy, ItemKind.FILE, ALICE).refusals()).isEmpty();
        }

        @Test
        void aStickyFolderOnlyItsOwnerCanWriteHasNoSuchRule() throws IOException {
            Path policy = file("private/policy.yaml");
            disk.set(policy.getParent(), alice(01755)).set(policy, mallory(0644));

            assertThat(check(policy, ItemKind.FILE, ALICE).refusals()).isEmpty();
        }

        /** A stranger's link in /tmp could point anywhere: the link's own owner counts. */
        @Test
        void aLinkAStrangerCreatedFirstIsRefused() throws IOException {
            Path real = folder("srv/airlock.approvals");
            Path link = dir.resolve("tmp/airlock.approvals");
            Files.createDirectories(link.getParent());
            assumeTrue(symbolicLink(link, real), "this system lets the test create symbolic links");
            disk.set(dir.resolve("tmp"), root(01777)).set(link, mallory(0777)).set(real, alice(0755));

            assertThat(check(link, ItemKind.FOLDER, ALICE).refusals()).singleElement().asString()
                    .contains(link + " belongs to mallory");
        }
    }

    @Nested
    class Owners {

        @Test
        void anyOwnerIsAcceptedAndFolderOwnersOnTheWayAreNamed() throws IOException {
            Path policy = file("srv/airlock/policy.yaml");
            disk.set(policy.getParent(), alice(0755)).set(policy, mallory(0644));

            Finding finding = check(policy, ItemKind.FILE, ALICE);

            assertThat(finding.refusals()).isEmpty();
            assertThat(finding.owner()).contains(new Who("mallory", 1002));
            assertThat(finding.otherOwners()).containsExactly(ALICE);
        }

        @Test
        void rootAndTheItemsOwnerAreNotNamedAgain() throws IOException {
            Path policy = file("srv/airlock/policy.yaml");
            disk.set(policy.getParent(), alice(0755)).set(policy, alice(0644));

            assertThat(check(policy, ItemKind.FILE).otherOwners()).isEmpty();
        }

        @Test
        void aMissingItemHasNoOwnerButItsFoldersOwnersAreNamed() throws IOException {
            Path srv = folder("srv");
            disk.set(srv, alice(0755));

            Finding finding = check(srv.resolve("airlock.audit"), ItemKind.FOLDER);

            assertThat(finding.owner()).isEmpty();
            assertThat(finding.otherOwners()).containsExactly(ALICE);
        }
    }

    @Nested
    class Links {

        /** A link from a safe folder into an unsafe one: the folders the target passes through count. */
        @Test
        void theTargetsFoldersAreChecked() throws IOException {
            Path policy = file("open/policy.yaml");
            Path link = dir.resolve("srv/policy.yaml");
            Files.createDirectories(link.getParent());
            assumeTrue(symbolicLink(link, policy), "this system lets the test create symbolic links");
            disk.set(dir.resolve("open"), root(0777)).set(policy, alice(0644));

            Finding finding = check(link, ItemKind.FILE);

            assertThat(finding.resolved()).isEqualTo(policy);
            assertThat(finding.refusals()).singleElement().asString().startsWith(dir.resolve("open") + " can be changed");
        }

        /** Whoever can change the link's folder can point the link somewhere else. */
        @Test
        void theLinksOwnFolderIsChecked() throws IOException {
            Path policy = file("srv/policy.yaml");
            Path link = dir.resolve("open/policy.yaml");
            Files.createDirectories(link.getParent());
            assumeTrue(symbolicLink(link, policy), "this system lets the test create symbolic links");
            disk.set(dir.resolve("open"), root(0777)).set(policy, alice(0644));

            assertThat(check(link, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith(dir.resolve("open") + " can be changed");
        }
    }

    @Nested
    class Failures {

        @Test
        void permissionsThatCannotBeReadAreRefused() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.fail(policy, new AccessDeniedException(policy.toString()));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith("could not read the permissions of " + policy);
        }

        @Test
        void aDriveWithoutPermissionsIsRefusedWithTheReason() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.fail(policy, new FileSystemException(policy.toString(), null, "the drive keeps no permissions"));

            assertThat(check(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .endsWith(": the drive keeps no permissions");
        }
    }

    // ---- Windows access lists, with stand-in accounts ----

    private record Account(String getName) implements UserPrincipal {
    }

    private static final UserPrincipal SYSTEM = new Account("NT AUTHORITY\\SYSTEM");
    private static final UserPrincipal ADMINISTRATORS = new Account("BUILTIN\\Administrators");
    private static final UserPrincipal AIRLOCK = new Account("HOST\\airlock");
    private static final UserPrincipal OWNER = new Account("HOST\\alice");
    private static final UserPrincipal USERS = new Account("BUILTIN\\Users");

    /** Folders not set belong to SYSTEM, as on a Windows drive. */
    private Finding windowsCheck(Path path, ItemKind kind) {
        disk.otherwise(acl(SYSTEM));
        Identity identity = new Identity(new Who(AIRLOCK.getName(), AIRLOCK),
                List.of(new Who(SYSTEM.getName(), SYSTEM), new Who(ADMINISTRATORS.getName(), ADMINISTRATORS)));
        return new GuardrailCheck(disk, identity).check(path, kind);
    }

    private static AclEntry allow(UserPrincipal who, AclEntryPermission... rights) {
        return entry(AclEntryType.ALLOW, who, Set.of(), rights);
    }

    private static AclEntry entry(AclEntryType type, UserPrincipal who, Set<AclEntryFlag> flags, AclEntryPermission... rights) {
        AclEntry.Builder builder = AclEntry.newBuilder().setType(type).setPrincipal(who).setFlags(flags);
        builder.setPermissions(rights.length == 0 ? EnumSet.noneOf(AclEntryPermission.class) : EnumSet.of(rights[0], rights));
        return builder.build();
    }

    /** Full control for the owner, SYSTEM and Administrators, as Windows sets up a user's files. */
    private static Access.Acl acl(UserPrincipal owner, AclEntry... more) {
        AclEntryPermission[] all = AclEntryPermission.values();
        List<AclEntry> entries = new java.util.ArrayList<>(List.of(allow(owner, all), allow(SYSTEM, all), allow(ADMINISTRATORS, all)));
        entries.addAll(List.of(more));
        return new Access.Acl(owner, entries);
    }

    @Nested
    class AccessLists {

        @Test
        void theOwnerAndTheTrustedAccountsAreAccepted() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, acl(OWNER, allow(AIRLOCK, AclEntryPermission.READ_DATA)));

            Finding finding = windowsCheck(policy, ItemKind.FILE);

            assertThat(finding.refusals()).isEmpty();
            assertThat(finding.owner()).contains(new Who(OWNER.getName(), OWNER));
        }

        @Test
        void anyoneElseWhoMayWriteTheFileIsRefused() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, acl(OWNER, allow(USERS, AclEntryPermission.READ_DATA, AclEntryPermission.WRITE_DATA)));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains(policy + " lets BUILTIN\\Users write data", "README");
        }

        @Test
        void readingIsNotRefused() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, acl(OWNER, allow(USERS, AclEntryPermission.READ_DATA, AclEntryPermission.READ_ACL,
                    AclEntryPermission.EXECUTE, AclEntryPermission.SYNCHRONIZE)));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).isEmpty();
        }

        /** Item 6a: Java gives an empty list for a file with no access list, which lets everyone in. */
        @Test
        void anEmptyAccessListIsRefused() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, new Access.Acl(OWNER, List.of()));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains("no access list entries", "icacls \"" + policy + "\" /reset");
        }

        /** Item 6d: a deny entry can only take rights away, so it is ignored, never trusted. */
        @Test
        void aDenyEntryNeitherRefusesNorExcuses() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, acl(OWNER, entry(AclEntryType.DENY, USERS, Set.of(), AclEntryPermission.WRITE_DATA)));
            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).isEmpty();

            disk.set(policy, acl(OWNER,
                    entry(AclEntryType.DENY, USERS, Set.of(), AclEntryPermission.WRITE_DATA),
                    allow(USERS, AclEntryPermission.WRITE_DATA)));
            assertThat(windowsCheck(policy, ItemKind.FILE).refused()).isTrue();
        }

        @Test
        void anEntryForWhatIsCreatedInsideLaterIsIgnored() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy.getParent(), acl(OWNER,
                    entry(AclEntryType.ALLOW, USERS, Set.of(AclEntryFlag.INHERIT_ONLY, AclEntryFlag.FILE_INHERIT), AclEntryPermission.WRITE_DATA)));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).isEmpty();
        }

        /** Rights Java cannot name (generic ones) show as an empty set: what they allow is unknown. */
        @Test
        void anEntryWhoseRightsJavaCannotReadIsRefused() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(policy, acl(OWNER, allow(USERS)));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .contains("whose rights Java cannot read");
        }

        /** Item P2: higher up, adding something new is harmless; replacing what is there is not. */
        @Test
        void higherUpOnlyRightsThatReplaceSomethingCount() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            Path srv = dir.resolve("srv");
            disk.set(srv, acl(OWNER, allow(USERS, AclEntryPermission.WRITE_DATA, AclEntryPermission.APPEND_DATA)));
            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).isEmpty();

            for (AclEntryPermission right : List.of(AclEntryPermission.DELETE_CHILD, AclEntryPermission.DELETE,
                    AclEntryPermission.WRITE_ACL, AclEntryPermission.WRITE_OWNER)) {
                disk.set(srv, acl(OWNER, allow(USERS, right)));
                assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).as(right.name()).singleElement().asString()
                        .startsWith(srv + " lets BUILTIN\\Users");
            }
        }

        @Test
        void directlyAboveTheItemAddingCountsToo() throws IOException {
            Path policy = file("srv/guardrails/policy.yaml");
            disk.set(policy.getParent(), acl(OWNER, allow(USERS, AclEntryPermission.WRITE_DATA)));

            assertThat(windowsCheck(policy, ItemKind.FILE).refused()).isTrue();
        }

        @Test
        void inAFolderWhereNewFilesMatterAddingCounts() throws IOException {
            Path decisions = folder("airlock.approvals/decisions");
            disk.set(decisions, acl(OWNER, allow(USERS, AclEntryPermission.WRITE_DATA)));

            assertThat(windowsCheck(decisions, ItemKind.FOLDER).refused()).isTrue();
        }

        /** icacls /reset on a drive's root has nothing to inherit, and would leave it empty. */
        @Test
        void theFixForADriveRootIsNeverReset() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(dir.getRoot(), new Access.Acl(SYSTEM, List.of()));

            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith(dir.getRoot() + " has no access list entries")
                    .doesNotContain("/reset \"" + dir.getRoot())
                    .contains("do not run icacls /reset on a drive's root");
        }

        /** A config at C:\\airlock.yaml would have its audit folder created in the drive's root. */
        @Test
        void theFixForAFolderToCreateInADriveRootIsToCreateItFirst() throws IOException {
            Path root = dir.getRoot();
            disk.set(root, acl(SYSTEM, allow(USERS, AclEntryPermission.APPEND_DATA)));
            Path missing = root.resolve("airlock-test-" + System.nanoTime() + ".audit");

            assertThat(windowsCheck(missing, ItemKind.FOLDER).refusals()).singleElement().asString()
                    .contains("create " + missing + " first")
                    .doesNotContain("remove that entry");
        }

        /** Item 6e: a drive's root cannot be deleted or renamed; deleting inside it still counts. */
        @Test
        void deletingTheDriveRootItselfDoesNotCount() throws IOException {
            Path policy = file("srv/policy.yaml");
            disk.set(dir.getRoot(), acl(SYSTEM, allow(USERS, AclEntryPermission.DELETE)));
            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).isEmpty();

            disk.set(dir.getRoot(), acl(SYSTEM, allow(USERS, AclEntryPermission.DELETE_CHILD)));
            assertThat(windowsCheck(policy, ItemKind.FILE).refusals()).singleElement().asString()
                    .startsWith(dir.getRoot() + " lets BUILTIN\\Users delete child");
        }

        @Test
        void eachFoldersOwnOwnerIsAccepted() throws IOException {
            Path policy = file("srv/policy.yaml");
            UserPrincipal bob = new Account("HOST\\bob");
            disk.set(policy.getParent(), acl(bob)).set(policy, acl(OWNER));

            Finding finding = windowsCheck(policy, ItemKind.FILE);

            assertThat(finding.refusals()).isEmpty();
            assertThat(finding.otherOwners()).containsExactly(new Who(bob.getName(), bob));
        }
    }
}
