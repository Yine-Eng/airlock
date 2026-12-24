package io.github.yineeng.airlock.core.permission;

/** What kind of item is checked. */
public enum ItemKind {

    /** A file whose content matters: the config, the policy or the lockfile. */
    FILE,

    /** A folder where a new file matters: the decisions folder or the audit folder. */
    FOLDER
}
