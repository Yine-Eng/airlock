package io.github.yineeng.airlock.core.permission;

import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.UserPrincipal;
import java.util.Map;

/** Reads permissions from the disk. */
final class DiskInspector implements Inspector {

    private final boolean unix = FileSystems.getDefault().supportedFileAttributeViews().contains("unix");

    @Override
    public Access access(Path path) throws IOException {
        if (unix) {
            // "unix:mode" holds the sticky bit too, which the posix permissions leave out
            Map<String, Object> attributes = Files.readAttributes(path, "unix:uid,mode,owner,group", LinkOption.NOFOLLOW_LINKS);
            return new Access.Posix(
                    (Integer) attributes.get("uid"),
                    ((UserPrincipal) attributes.get("owner")).getName(),
                    ((GroupPrincipal) attributes.get("group")).getName(),
                    (Integer) attributes.get("mode") & 07777);
        }
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null || !Files.getFileStore(path).supportsFileAttributeView(AclFileAttributeView.class)) {
            throw new FileSystemException(path.toString(), null,
                    "the drive keeps no permissions (FAT or exFAT, for example), so anyone could change it");
        }
        return new Access.Acl(view.getOwner(), view.getAcl());
    }

    @Override
    public boolean writable(Path path) {
        return Files.isWritable(path);
    }
}
