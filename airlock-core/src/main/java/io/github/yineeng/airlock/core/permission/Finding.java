package io.github.yineeng.airlock.core.permission;

import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What the check found about one guardrail file or folder.
 *
 * @param path the path as given
 * @param resolved the path with every link resolved; when the item is missing, the deepest folder
 *     that exists, where it would be created
 * @param exists whether the item exists
 * @param refusals why airlock must not use it, each with a fix; empty when it is safe
 * @param writableByAirlock whether airlock's own user can change or replace it, or add to it, so
 *     that whoever takes over airlock could change its guardrails too
 * @param owner the item's owner, when it exists
 * @param otherOwners owners of folders on the way who are neither trusted (root, or the Windows
 *     system accounts) nor the item's owner: each could change the folder's permissions
 */
public record Finding(
        Path path,
        Path resolved,
        boolean exists,
        List<String> refusals,
        boolean writableByAirlock,
        Optional<Who> owner,
        List<Who> otherOwners) {

    public Finding {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(resolved, "resolved");
        refusals = List.copyOf(refusals);
        Objects.requireNonNull(owner, "owner");
        otherOwners = List.copyOf(otherOwners);
    }

    public boolean refused() {
        return !refusals.isEmpty();
    }
}
