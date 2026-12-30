package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ManagedSecretEnvironmentTest {
    @Test void rejectsUnsafeBindingsBeforeOpeningSftp() {
        for (var name : new String[]{"PATH", "BASH_ENV", "IFS", "__mse_test", "BAD-NAME", "A;exit", "1A"})
            assertThrows(IllegalArgumentException.class,
                    () -> ManagedSecretEnvironment.copyAndValidate(Map.of(name, "dummy")));
        assertThrows(IllegalArgumentException.class,
                () -> ManagedSecretEnvironment.copyAndValidate(Map.of("WP_TEST", "invalid\0value")));
    }

    @Test void preservesWhitespaceAndEmptyValues() {
        var original = Map.of("WP_TEST", "  a\nb\n\n", "WP_EMPTY", "");
        assertEquals(original, ManagedSecretEnvironment.copyAndValidate(original));
    }
}
