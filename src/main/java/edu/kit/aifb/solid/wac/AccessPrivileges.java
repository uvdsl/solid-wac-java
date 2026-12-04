package edu.kit.aifb.solid.wac;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public class AccessPrivileges {

    private final Set<AccessMode> userModes;
    private final Set<AccessMode> publicModes;

    public AccessPrivileges(Set<AccessMode> userModes, Set<AccessMode> publicModes) {
        this.userModes = userModes.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(userModes));
        this.publicModes = publicModes.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(publicModes));
    }

    public Set<AccessMode> getUserModes() {
        return userModes;
    }

    public Set<AccessMode> getPublicModes() {
        return publicModes;
    }

    public boolean allows(AccessMode required) {
        return userModes.stream().anyMatch(m -> m.satisfies(required));
    }

    /**
     * Formats the WAC-Allow header field-value per WAC §6.1 ABNF.
     * Expands acl:Write to also advertise "append" so clients checking header tokens
     * do not need to infer mode entailment.
     */
    public String toWacAllowHeader() {
        List<String> params = new ArrayList<>(2);
        if (!userModes.isEmpty()) {
            params.add("user=\"" + formatModes(userModes) + "\"");
        }
        if (!publicModes.isEmpty()) {
            params.add("public=\"" + formatModes(publicModes) + "\"");
        }
        return String.join(", ", params);
    }

    private static String formatModes(Set<AccessMode> modes) {
        EnumSet<AccessMode> expanded = EnumSet.copyOf(modes);
        if (expanded.contains(AccessMode.WRITE)) {
            expanded.add(AccessMode.APPEND);
        }
        return expanded.stream()
                .map(AccessMode::getHeaderToken)
                .collect(Collectors.joining(" "));
    }
}