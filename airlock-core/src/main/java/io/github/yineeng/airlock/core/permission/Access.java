package io.github.yineeng.airlock.core.permission;

import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Objects;

/** Who owns one file or folder and who may change it, read without following a link. */
sealed interface Access {

    /** The owner, as an account to compare. */
    Who owner();

    /**
     * Linux and macOS.
     *
     * @param mode the permission bits and the sticky bit ({@code 01000})
     */
    record Posix(int uid, String user, String group, int mode) implements Access {

        static final int STICKY = 01000;

        public Posix {
            Objects.requireNonNull(user, "user");
            Objects.requireNonNull(group, "group");
        }

        @Override
        public Who owner() {
            return new Who(user, uid);
        }

        boolean sticky() {
            return (mode & STICKY) != 0;
        }

        /**
         * A group with the owner's name is taken as the owner's own (Ubuntu and Debian make one for
         * each user). That is a check of the name only, not of who is in the group.
         */
        boolean privateGroup() {
            return group.equals(user) && !nameless();
        }

        /**
         * An owner with no name shows as its number, and so does a group. Equal numbers prove
         * nothing: user 2000 and group 2000 can be unrelated.
         */
        boolean nameless() {
            return !user.isEmpty() && user.chars().allMatch(c -> c >= '0' && c <= '9');
        }

        boolean othersCanWrite() {
            return (mode & 0002) != 0;
        }

        boolean groupCanWrite() {
            return (mode & 0020) != 0 && !privateGroup();
        }

        /** Whether anyone but the owner can add, remove or rename entries. */
        boolean shared() {
            return othersCanWrite() || groupCanWrite();
        }
    }

    /** Windows. */
    record Acl(UserPrincipal principal, List<AclEntry> entries) implements Access {

        public Acl {
            Objects.requireNonNull(principal, "principal");
            entries = List.copyOf(entries);
        }

        @Override
        public Who owner() {
            return new Who(principal.getName(), principal);
        }
    }
}
