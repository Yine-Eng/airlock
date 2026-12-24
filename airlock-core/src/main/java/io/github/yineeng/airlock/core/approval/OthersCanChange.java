package io.github.yineeng.airlock.core.approval;

import java.nio.file.Path;
import java.util.List;

/**
 * Says whether anyone else could change a decision file. A decision someone else could have
 * changed, a rejection turned into an approval for instance, never counts.
 *
 * <p>{@code serve} passes airlock's permission check. A decision file it refuses is usually one
 * an older airlock wrote with the umask's permissions, or one a person copied in by hand.
 */
@FunctionalInterface
public interface OthersCanChange {

    /**
     * Why someone other than the file's owner, airlock's own user or an account trusted to run the
     * machine could change the file, or the folders that lead to it.
     *
     * @return one reason for each way they could; empty if nobody else could
     */
    List<String> reasons(Path file);
}
