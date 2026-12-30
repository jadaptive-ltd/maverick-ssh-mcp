// SPDX-License-Identifier: Apache-2.0
package com.jadaptive.relay;

import java.util.List;
import java.util.Map;
import java.util.Set;

/** Form v1 envelopes. No reflection, transport or JSON binding dependencies. */
public final class RelayForms {
    private RelayForms() {}
    public static final String VERSION = "secure-relay/form/1";
    public static final String COMMAND = "command-review";
    public static Map<String,String> commandReview() {
        return Map.of("schema",VERSION,"preset",COMMAND);
    }
    public static String decision(Object value) {
        if (!(value instanceof String choice) || !Set.of("allow","block","allow_ssh_account",
                "allow_node","allow_global","block_ssh_account","block_node","block_global").contains(choice))
            throw new IllegalArgumentException("Invalid command review");
        return choice;
    }
    /** Browser v1 form extension. Supply title, description, challenge and publicKey separately. */
    public static Map<String,Object> browser(Map<String,?> wizard) {
        return Map.of("fields",List.of(),"actions",List.of(),"wizard",wizard);
    }
    public static Map<String,Object> wizard(List<Map<String,?>> pages) {
        if (pages.isEmpty() || pages.size()>12) throw new IllegalArgumentException("Invalid page count");
        return Map.of("schema",VERSION,"pages",List.copyOf(pages));
    }
    public static Map<String,String> when(String field,String value) {
        return Map.of("field",field,"equals",value);
    }
    public static Map<String,String> action(String type,String id,String label) {
        return Map.of("type",type,"id",id,"label",label);
    }
    /** Check the envelope. Applications must validate action, values and policy for their form. */
    public static Map<?,?> response(Object value) {
        if (!(value instanceof Map<?,?> m) || !m.keySet().equals(Set.of("action","values"))
                || !(m.get("action") instanceof String id) || !id.matches("[a-z][a-z0-9_-]{0,31}")
                || !(m.get("values") instanceof Map<?,?> values) || values.size()>48
                || !values.entrySet().stream().allMatch(e -> e.getKey() instanceof String k &&
                    k.matches("[a-z][a-z0-9_-]{0,31}") && e.getValue() instanceof String s && s.length()<=512))
            throw new IllegalArgumentException("Invalid form response");
        return m;
    }
}
