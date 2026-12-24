package io.github.yineeng.airlock.core.permission;

/** What a file or folder is to the item being checked, which decides what may not be shared. */
enum Role {

    /**
     * A folder higher up. Only replacing what is already in it matters, so on Linux and macOS a
     * sticky folder that others can write is accepted: they cannot rename or delete what is not
     * theirs.
     */
    ABOVE,

    /** The folder directly holding the item. The same as {@link #ABOVE}, except on Windows. */
    PARENT,

    /**
     * A folder where a new file matters: the decisions or audit folder, or the folder where a
     * missing item would be created. Nobody else may add to it, sticky or not.
     */
    NEW_FILES,

    /**
     * The folder where a missing item would be created: the same as {@link #NEW_FILES}, but the
     * fix is to create the item first, not to change a folder that may be the system's own.
     */
    CREATE_IN,

    /** A guardrail file: nobody else may change or replace it. */
    FILE;

    static Role stricter(Role a, Role b) {
        return a.compareTo(b) >= 0 ? a : b;
    }

    /** Whether a sticky folder that others can write is acceptable in this role. */
    boolean stickyIsEnough() {
        return this == ABOVE || this == PARENT;
    }
}
