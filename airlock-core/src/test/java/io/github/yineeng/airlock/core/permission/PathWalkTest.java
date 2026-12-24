package io.github.yineeng.airlock.core.permission;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PathWalkTest {

    @TempDir
    Path temp;

    private Path dir;

    @BeforeEach
    void resolveTemp() throws IOException {
        dir = temp.toRealPath();
    }

    @Test
    void everyFolderUpToTheRootIsCheckedWithTheItemLast() throws IOException {
        Path policy = Files.createDirectories(dir.resolve("srv/airlock")).resolve("policy.yaml");
        Files.writeString(policy, "x");

        PathWalk walk = PathWalk.of(policy);
        List<PathWalk.Target> targets = walk.targets(ItemKind.FILE);

        assertThat(walk.exists()).isTrue();
        assertThat(walk.item()).isEqualTo(policy);
        assertThat(targets.getFirst()).isEqualTo(new PathWalk.Target(dir.getRoot(), Role.ABOVE));
        assertThat(targets).endsWith(
                new PathWalk.Target(dir.resolve("srv"), Role.ABOVE),
                new PathWalk.Target(policy.getParent(), Role.PARENT),
                new PathWalk.Target(policy, Role.FILE));
        assertThat(targets).extracting(PathWalk.Target::path).doesNotHaveDuplicates()
                .contains(dir.getParent());
    }

    @Test
    void aFolderWhereNewFilesMatterIsCheckedAsSuch() throws IOException {
        Path decisions = Files.createDirectories(dir.resolve("airlock.approvals/decisions"));

        assertThat(PathWalk.of(decisions).targets(ItemKind.FOLDER)).endsWith(
                new PathWalk.Target(decisions.getParent(), Role.PARENT),
                new PathWalk.Target(decisions, Role.NEW_FILES));
    }

    @Test
    void aMissingItemStopsAtTheDeepestFolderThatExists() throws IOException {
        Path srv = Files.createDirectories(dir.resolve("srv"));

        PathWalk walk = PathWalk.of(srv.resolve("airlock.audit/more"));

        assertThat(walk.exists()).isFalse();
        assertThat(walk.item()).isEqualTo(srv);
        assertThat(walk.targets(ItemKind.FOLDER)).last().isEqualTo(new PathWalk.Target(srv, Role.CREATE_IN));
        assertThat(walk.missing()).isEqualTo(srv.resolve("airlock.audit"));
        assertThat(walk.lookups()).contains(new PathWalk.Lookup(srv, srv.resolve("airlock.audit")));
    }

    @Test
    void aRelativePathStartsAtTheWorkingFolder() throws IOException {
        Path here = Path.of("").toRealPath();

        assertThat(PathWalk.of(Path.of(".")).item()).isEqualTo(here);
    }

    @Test
    void dotDotGoesUpFromWhereALinkReallyLed() throws IOException {
        Path real = Files.createDirectories(dir.resolve("real/inner"));
        Files.writeString(dir.resolve("real/policy.yaml"), "x");
        Path link = dir.resolve("link");
        assumeTrue(GuardrailCheckTest.symbolicLink(link, real), "this system lets the test create symbolic links");

        // link/.. is real, not dir: the system resolves the link before going up
        PathWalk walk = PathWalk.of(dir.resolve("link/../policy.yaml"));

        assertThat(walk.exists()).isTrue();
        assertThat(walk.item()).isEqualTo(dir.resolve("real/policy.yaml"));
    }

    @Test
    void aLinkIsFollowedAndEveryFolderOnTheWayIsLookedUp() throws IOException {
        Path target = Files.createDirectories(dir.resolve("a/b")).resolve("policy.yaml");
        Files.writeString(target, "x");
        Path link = Files.createDirectories(dir.resolve("c")).resolve("policy.yaml");
        assumeTrue(GuardrailCheckTest.symbolicLink(link, Path.of("../a/b/policy.yaml")), "this system lets the test create symbolic links");

        PathWalk walk = PathWalk.of(link);

        assertThat(walk.item()).isEqualTo(target);
        assertThat(walk.lookups()).contains(
                new PathWalk.Lookup(dir.resolve("c"), link),
                new PathWalk.Lookup(dir.resolve("a"), dir.resolve("a/b")));
        assertThat(walk.targets(ItemKind.FILE)).extracting(PathWalk.Target::path)
                .contains(dir.resolve("c"), dir.resolve("a"), dir.resolve("a/b"));
    }

    @Test
    void linksInALoopAreRefused() throws IOException {
        Path one = dir.resolve("one");
        Path two = dir.resolve("two");
        assumeTrue(GuardrailCheckTest.symbolicLink(one, two), "this system lets the test create symbolic links");
        GuardrailCheckTest.symbolicLink(two, one);

        assertThatThrownBy(() -> PathWalk.of(one.resolve("policy.yaml")))
                .isInstanceOf(FileSystemException.class)
                .hasMessageContaining("too many symbolic links");
    }

    /** Java sees a Windows junction as a plain folder; the real path still counts. */
    @Test
    void aWindowsJunctionsTargetFoldersAreLookedUp() throws Exception {
        assumeTrue(System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows"), "Windows");
        Path target = Files.createDirectories(dir.resolve("a/b"));
        Files.writeString(target.resolve("policy.yaml"), "x");
        Path junction = dir.resolve("j");
        Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", junction.toString(), target.toString())
                .redirectErrorStream(true).start();
        mklink.getInputStream().readAllBytes();
        assertThat(mklink.waitFor()).isZero();
        assertThat(Files.isSymbolicLink(junction)).isFalse();

        PathWalk walk = PathWalk.of(junction.resolve("policy.yaml"));

        assertThat(walk.item()).isEqualTo(target.resolve("policy.yaml"));
        assertThat(walk.targets(ItemKind.FILE)).extracting(PathWalk.Target::path)
                .contains(junction, dir.resolve("a"), target);
    }
}
