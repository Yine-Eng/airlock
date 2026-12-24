package io.github.yineeng.airlock.core.permission;

import java.util.Objects;

/**
 * An account that can own files: a name to show people, and what really tells accounts apart (a
 * user id on Linux and macOS, a Windows principal, which compares by security id).
 */
public record Who(String name, Object id) {

    public Who {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(id, "id");
    }

    /** An account that matches no other, for when airlock cannot tell who it runs as. */
    static Who unknown(String name) {
        return new Who(name, new Object());
    }

    /** Only the id counts: the same account can show under two names. */
    @Override
    public boolean equals(Object other) {
        return other instanceof Who who && id.equals(who.id);
    }

    /**
     * Windows principals hash by name but compare by security id, so they all share one hash
     * here; there are only ever a handful.
     */
    @Override
    public int hashCode() {
        return id instanceof Integer uid ? uid : 0;
    }

    @Override
    public String toString() {
        return name;
    }
}
