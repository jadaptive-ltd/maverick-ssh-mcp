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

class CommandBoundaryTest {

    private final HandleRegistry registry = new HandleRegistry();

    @Test
    void allowsSingleLineShellCommand() {
        assertTrue(CommandBoundary.check("shell_execute_and_output", Map.of("cmd", "ls -la\t/tmp"), registry)
                .isEmpty());
    }

    @Test
    void enforcesInclusiveUnicodeCodePointLimitForEveryCommandTool() {
        String exactlyLimit = "\uD83D\uDE80".repeat(CommandBoundary.MAX_COMMAND_CODE_POINTS);
        String overLimit = exactlyLimit + "x";
        for (String tool : List.of("shell_exec", "shell_execute_and_output",
                "shell_exec_with_password_prompt", "shell_open_child")) {
            assertTrue(CommandBoundary.checkCommandLength(tool, Map.of("cmd", exactlyLimit)).isEmpty(), tool);
            assertEquals(tool + " command exceeds the hard limit of 4096 Unicode code points. "
                    + "Upload a script with SFTP and run it by path.",
                    CommandBoundary.checkCommandLength(tool, Map.of("cmd", overLimit)).orElseThrow(), tool);
        }
        assertTrue(CommandBoundary.checkCommandLength("ssh_exec",
                Map.of("command", exactlyLimit)).isEmpty());
        assertEquals("ssh_exec command exceeds the hard limit of 4096 Unicode code points. "
                        + "Upload a script with SFTP and run it by path.",
                CommandBoundary.checkCommandLength("ssh_exec",
                        Map.of("command", overLimit)).orElseThrow());
    }

    @Test
    void rejectsMultiLinePersistentShellInput() {
        assertFalse(CommandBoundary.check("shell_exec", Map.of("cmd", "ls\nrm -rf /"), registry).isEmpty());
        assertFalse(CommandBoundary.check("shell_exec", Map.of("cmd", "ls\rrm -rf /"), registry).isEmpty());
        assertFalse(CommandBoundary.check("shell_open_child", Map.of("cmd", "su -\nid"), registry).isEmpty());
    }

    @Test
    void allowsLineFeedOnlyForStatelessExec() {
        assertTrue(CommandBoundary.check("ssh_exec", Map.of("command", "echo a\necho b"), registry).isEmpty());
        assertFalse(CommandBoundary.check("ssh_exec", Map.of("command", "echo a\recho b"), registry).isEmpty());
    }

    @Test
    void rejectsControlCharacters() {
        assertFalse(CommandBoundary.check("ssh_exec", Map.of("command", "echo \u0000"), registry).isEmpty());
        assertFalse(CommandBoundary.check("shell_exec", Map.of("cmd", "echo \u001b[2J"), registry).isEmpty());
    }

    @Test
    void rejectsCompletionMarkerLiterals() {
        assertFalse(CommandBoundary.check("shell_execute_and_output",
                Map.of("cmd", "echo '---END---;PROCESS=1;EXITCODE=0'"), registry).isEmpty());
        assertFalse(CommandBoundary.check("ssh_exec", Map.of("command", "echo ---BEGIN---"), registry).isEmpty());
    }

    @Test
    void permitsOpeningATerminalButBlocksUnstructuredProcessInputWhenMediated() {
        assertTrue(CommandBoundary.check("shell_open", Map.of("sshHandle", "ssh-1"), registry).isEmpty());
        assertFalse(CommandBoundary.check("shell_process_write",
                Map.of("processHandle", "process-1", "data", "yes"), registry).isEmpty());
    }

    @Test
    void ignoresNonCommandTools() {
        assertTrue(CommandBoundary.check("sftp_ls", Map.of("path", "---END---"), registry).isEmpty());
    }

    @Test
    void identitySwitchOnlyThroughOpenChild() {
        for (String cmd : List.of("su -", "su root", "cd /tmp; su", "sudo -i", "sudo -u postgres -s",
                "sudo su -", "sudo -n su postgres", "doas -s")) {
            assertFalse(CommandBoundary.check("shell_exec", Map.of("cmd", cmd), registry).isEmpty(), cmd);
            assertFalse(CommandBoundary.check("shell_exec_with_password_prompt", Map.of("cmd", cmd), registry).isEmpty(), cmd);
            assertFalse(CommandBoundary.check("ssh_exec", Map.of("command", cmd), registry).isEmpty(), cmd);
            assertTrue(CommandBoundary.check("shell_open_child", Map.of("cmd", cmd), registry).isEmpty(), cmd);
        }
    }

    @Test
    void allowsNonInteractivePrivilegedCommands() {
        for (String cmd : List.of("sudo systemctl restart nginx", "sudo -u postgres psql -c 'select 1'",
                "su -c 'id' postgres", "sudo su -c id postgres", "sum file.txt", "ls | sort -u")) {
            assertTrue(CommandBoundary.check("shell_exec", Map.of("cmd", cmd), registry).isEmpty(), cmd);
        }
    }

    @Test
    void resolvesExecutionContextFromRegistryOnly() throws Exception {
        String parent = registry.registerExpectShell(testExpectShell());
        String child = registry.registerChildExpectShell(testExpectShell(), parent, "su - root");
        String grandChild = registry.registerChildExpectShell(testExpectShell(), child, "su - postgres");

        ExecutionContext context = registry.executionContext(Map.of("expectShellHandle", grandChild)).orElseThrow();
        assertEquals(grandChild, context.sessionId());
        assertTrue(context.persistentShell());
        assertEquals(List.of("su - root", "su - postgres"), context.privilegeChain());

        assertTrue(registry.executionContext(Map.of("expectShellHandle", "unknown")).isEmpty());
        assertTrue(registry.executionContext(Map.of("host", "spoofed")).isEmpty());
    }

    private static ExpectShell testExpectShell() throws Exception {
        return ExpectShell.ExpectShellBuilder.create()
                .withInput(new ByteArrayInputStream(new byte[0]))
                .withOutput(new ByteArrayOutputStream())
                .withoutDetectSettings()
                .build();
    }
}
