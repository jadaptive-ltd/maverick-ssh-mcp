package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.sshtools.client.shell.ExpectShell;

class HandleRegistryExpectShellTest {

    @Test
    void closesRegisteredExpectShellAndExposesSnapshot() throws Exception {
        HandleRegistry registry = new HandleRegistry();
        ExpectShell expectShell = testExpectShell();
        String expectShellHandle = registry.registerExpectShell(expectShell);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> expectShells = (List<Map<String, Object>>) registry.snapshot().get("expectshell");
        assertEquals(1, expectShells.size());

        assertTrue(registry.closeExpectShell(expectShellHandle));
        assertFalse(registry.closeExpectShell(expectShellHandle));
    }

    @Test
    void closesExpectShellOnRegistryShutdown() throws Exception {
        HandleRegistry registry = new HandleRegistry();
        ExpectShell expectShell = testExpectShell();
        registry.registerExpectShell(expectShell);

        registry.close();

        assertTrue(expectShell.isClosed());
    }

    @Test
    void evictsClosedExpectShellWithoutAffectingReplacement() throws Exception {
        HandleRegistry registry = new HandleRegistry();
        ExpectShell closedShell = testExpectShell();
        String closedHandle = registry.registerExpectShell(closedShell);
        closedShell.close();

        assertTrue(registry.expectShell(closedHandle).isEmpty());
        ExpectShell replacement = testExpectShell();
        String replacementHandle = registry.registerExpectShell(replacement);

        assertTrue(registry.expectShell(replacementHandle).isPresent());
        assertFalse(replacement.isClosed());
    }

    @Test
    void onlyActiveShellCanUseTheTerminalUntilEachNestedShellExits() throws Exception {
        try (var registry = new HandleRegistry()) {
            String terminal = "terminal-test";
            String parent = registry.registerExpectShell(testExpectShell(), terminal);
            String alias = registry.registerExpectShell(testExpectShell(), terminal);
            var parentArgs = Map.<String, Object>of("expectShellHandle", parent);
            var aliasArgs = Map.<String, Object>of("expectShellHandle", alias);
            var rawArgs = Map.<String, Object>of("shellHandle", terminal);
            Runnable release = registry.reserveElevation(terminal);
            assertFalse(registry.useTerminal(parentArgs, () -> true, () -> false));
            assertFalse(registry.useTerminal(rawArgs, () -> true, () -> false));
            String child = registry.registerChildExpectShell(testExpectShell(), parent, "su release");
            release.run();
            var childArgs = Map.<String, Object>of("expectShellHandle", child);
            assertFalse(registry.useTerminal(parentArgs, () -> true, () -> false));
            assertFalse(registry.useTerminal(aliasArgs, () -> true, () -> false));
            assertFalse(registry.useTerminal(rawArgs, () -> true, () -> false));
            assertTrue(registry.useTerminal(childArgs, () -> true, () -> false));
            String grandchild = registry.registerChildExpectShell(testExpectShell(), child, "su root");
            assertFalse(registry.useTerminal(childArgs, () -> true, () -> false));
            assertTrue(registry.forgetNestedExpectShell(grandchild));
            assertTrue(registry.useTerminal(childArgs, () -> true, () -> false));
            assertTrue(registry.forgetNestedExpectShell(child));
            assertTrue(registry.useTerminal(parentArgs, () -> true, () -> false));
            assertFalse(registry.expectShell(parent).orElseThrow().isClosed());
        }
    }

    private static ExpectShell testExpectShell() throws Exception {
        return ExpectShell.ExpectShellBuilder.create()
                .withInput(new ByteArrayInputStream(new byte[0]))
                .withOutput(new ByteArrayOutputStream())
                .withoutDetectSettings()
                .build();
    }
}