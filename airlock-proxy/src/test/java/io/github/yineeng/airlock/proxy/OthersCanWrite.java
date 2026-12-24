package io.github.yineeng.airlock.proxy;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/** Lets other users change a file or add to a folder: any user on Linux and macOS, Users on Windows. */
public final class OthersCanWrite {

    public static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    private OthersCanWrite() {
    }

    public static void allow(Path path) throws IOException {
        if (POSIX) {
            Set<PosixFilePermission> permissions = EnumSet.copyOf(Files.getPosixFilePermissions(path));
            permissions.add(PosixFilePermission.OTHERS_WRITE);
            Files.setPosixFilePermissions(path, permissions);
            return;
        }
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
        List<AclEntry> entries = new ArrayList<>(view.getAcl());
        entries.addFirst(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
                .setPrincipal(FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("BUILTIN\\Users"))
                .setPermissions(AclEntryPermission.WRITE_DATA, AclEntryPermission.APPEND_DATA).build());
        view.setAcl(entries);
    }
}
