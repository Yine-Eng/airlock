package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.GuardrailCheck;
import io.github.yineeng.airlock.core.permission.ItemKind;
import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.extension.AnnotatedElementContext;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.io.TempDirFactory;

/**
 * Every {@code @TempDir} of these tests: a folder only its owner and the system accounts can
 * change, in a place airlock accepts, since airlock refuses guardrail files others could change.
 *
 * <p>The place is the system's temporary folder if airlock accepts it, else {@code target/} in the
 * checkout. Either can be refused: a CI checkout on a drive "Authenticated Users" may change, or a
 * temporary folder a sandbox tool opened to its own accounts. If both are, the tests fail with
 * airlock's reasons; the rule is not loosened for them.
 */
public final class PrivateTempDirs implements TempDirFactory {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    private static Path base;

    @Override
    public Path createTempDirectory(AnnotatedElementContext element, ExtensionContext extension) throws IOException {
        return makePrivate(Files.createTempDirectory(base(), "junit"));
    }

    private static synchronized Path base() throws IOException {
        if (base != null) {
            return base;
        }
        List<String> refusals = new ArrayList<>();
        for (Path candidate : List.of(Path.of(System.getProperty("java.io.tmpdir")), Path.of("target", "private-tmp"))) {
            Path place = Files.createDirectories(candidate.toAbsolutePath());
            Path probe = makePrivate(Files.createTempDirectory(place, "probe"));
            Finding finding = GuardrailCheck.forThisMachine().check(probe, ItemKind.FOLDER);
            Files.delete(probe);
            if (!finding.refused()) {
                base = place;
                return base;
            }
            refusals.addAll(finding.refusals());
        }
        throw new IOException("airlock refuses every place for the tests' temporary folders: " + refusals);
    }

    /** Only its owner and the system accounts may change it; what is created inside inherits that. */
    static Path makePrivate(Path dir) throws IOException {
        if (POSIX) {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
            return dir;
        }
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
        return dir;
    }
}
