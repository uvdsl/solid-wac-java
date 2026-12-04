package edu.kit.aifb.solid.wac;

import java.util.Optional;

public enum AccessMode {
    READ(Namespaces.ACL + "Read", "read"),
    WRITE(Namespaces.ACL + "Write", "write"),
    APPEND(Namespaces.ACL + "Append", "append"),
    CONTROL(Namespaces.ACL + "Control", "control");

    private final String uri;
    private final String headerToken;

    AccessMode(String uri, String headerToken) {
        this.uri = uri;
        this.headerToken = headerToken;
    }

    public String getUri() {
        return uri;
    }

    public String getHeaderToken() {
        return headerToken;
    }

    public boolean satisfies(AccessMode required) {
        return this == required || (this == WRITE && required == APPEND);
    }

    public static Optional<AccessMode> from(String uri) {
        for (AccessMode mode : values()) {
            if (mode.uri.equals(uri)) {
                return Optional.of(mode);
            }
        }
        return Optional.empty();
    }
}