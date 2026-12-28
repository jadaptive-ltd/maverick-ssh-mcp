package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class McpToolsetSshExecTest {

    @Test
    void recordsOnlyTheCommandFieldForEachExecutionTool() {
        var arguments = Map.<String, Object>of("cmd", "sudo uptime", "command", "df -h",
                "passwordPrompt", "private", "input", "secret");
        for (String tool : List.of("shell_exec", "shell_execute_and_output",
                "shell_exec_with_password_prompt", "shell_open_child")) {
            assertEquals("sudo uptime", McpToolset.auditContext(tool, arguments, null));
        }
        assertEquals("df -h", McpToolset.auditContext("ssh_exec", arguments, null));
        assertEquals("", McpToolset.auditContext("shell_process_request_input", arguments, null));
    }

    @Test
    void shellExecutionAuditUsesTerminalLaunchStatusWithoutTransientStates() {
        for (String operationStatus : List.of("running", "starting", "authentication_required",
                "awaiting_approval", "processing")) {
            var values = Map.<String, Object>of("status", operationStatus);
            assertEquals("Success",
                    McpToolset.auditStatus("shell_exec", McpToolsetHelpers.ok(values), values, null));
        }
        var exited = Map.<String, Object>of("status", "exited", "exitCode", 7);
        assertEquals("Failed",
                McpToolset.auditStatus("shell_execute_and_output", McpToolsetHelpers.ok(exited), exited, 7));
        var denied = Map.<String, Object>of("approved", false);
        assertEquals("Failed",
                McpToolset.auditStatus("shell_exec", McpToolsetHelpers.ok(denied), denied, null));
        var pending = Map.<String, Object>of("status", "running");
        assertEquals("Started",
                McpToolset.auditStatus("ssh_exec", McpToolsetHelpers.ok(pending), pending, null));
    }

    @Test
    void deniedBeforeDispatchIsBlockedAndAuditOnlyMasksSecrets() {
        var result = McpToolset.blocked("shell_execute_and_output", "Policy denied");
        assertEquals("Blocked", McpToolset.auditStatus("shell_execute_and_output", result,
                (Map<?, ?>) result.structuredContent(), null));
        assertEquals("Failed", McpToolset.auditStatus("shell_exec", McpToolsetHelpers.error("failure"), Map.of(), null));
        for (String input : List.of("tool --access-token synthetic", "tool --pass synthetic", "echo synthetic" + "a".repeat(48) + "=", "curl --token 'synthetic value'", "export DB_PASSWORD=synthetic",
                "db mongodb://user:synthetic@db", "curl -H 'Authorization: Bearer synthetic'",
                "client --api-key=synthetic", "export MYTOKEN=synthetic")) {
            var args = Map.<String,Object>of("cmd", input);
            var shown = McpToolset.auditContext("shell_exec", args, null);
            assertEquals(false, shown.contains("synthetic"), shown);
            assertEquals(input, args.get("cmd"));
        }
        String projection = "mongosh --eval 'db.t.find({},{billableTokens:1})'";
        assertEquals(projection, CredentialRedactor.auditCommand(projection));
        assertEquals(false, CredentialRedactor.auditCommand(projection + " --token synthetic").contains("synthetic"));
    }

    @TempDir
    Path tempDir;

    @Test
    void mapsSshExecToolToPermissionGate() {
        assertEquals(StandardGatedTool.SSH_EXEC, StandardGatedTool.fromToolName("ssh_exec").orElseThrow());
    }

    @Test
    void registersStatelessSshExecToolContract() throws Exception {
        try (McpRuntime runtime = new McpRuntime(
                new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir)),
                new DumbToolGate(),
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null)) {
            runtime.start();

            HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp")
                    .build();

            try (McpSyncClient client = McpClient.sync(transport).build()) {
                client.initialize();
                var tools = client.listTools().tools();
                var export = System.getProperty("mcp.test.exportTools");
                if (export != null) {
                    new tools.jackson.databind.ObjectMapper().writeValue(Path.of(export).toFile(), tools);
                }
                for (var tool : tools) {
                    var hints = tool.annotations();
                    assertTrue(hints != null && hints.readOnlyHint() != null
                            && hints.destructiveHint() != null && hints.openWorldHint() != null, tool.name());
                    assertTrue(!hints.readOnlyHint() || !hints.destructiveHint(), tool.name());
                }
                McpSchema.Tool sshExec = tools.stream()
                        .filter(tool -> "ssh_exec".equals(tool.name()))
                        .findFirst()
                        .orElseThrow();

                assertEquals(false, sshExec.annotations().readOnlyHint());
                assertEquals(true, sshExec.annotations().destructiveHint());
                assertEquals(true, sshExec.annotations().openWorldHint());
                assertTrue(sshExec.description().contains("stateless"));
                assertEquals(List.of("sshHandle", "command"), sshExec.inputSchema().get("required"));
                @SuppressWarnings("unchecked")
                Map<String, Object> properties = (Map<String, Object>) sshExec.inputSchema().get("properties");
                assertEquals(4, properties.size());
                @SuppressWarnings("unchecked")
                Map<String, Object> command = (Map<String, Object>) properties.get("command");
                assertFalse(command.containsKey("maxLength"));
                assertTrue(command.get("description").toString().contains("4096"));
                assertTrue(command.get("description").toString().contains("SFTP"));
                assertTrue(properties.containsKey("timeoutMs"));
                assertTrue(properties.containsKey("charset"));
            }
        }
    }

    @Test
    void rejectsOversizedCommandThroughMcpClientWithSftpGuidance() throws Exception {
        try (McpRuntime runtime = new McpRuntime(
                new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir)),
                new DumbToolGate(),
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null)) {
            runtime.start();

            HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp")
                    .build();

            try (McpSyncClient client = McpClient.sync(transport).build()) {
                client.initialize();
                McpSchema.CallToolResult result = client.callTool(new McpSchema.CallToolRequest(
                        "ssh_exec",
                        Map.of("sshHandle", "ssh-missing", "command", "x".repeat(4097))));

                assertTrue(Boolean.TRUE.equals(result.isError()));
                assertTrue(result.content().toString().contains("SFTP"), result::toString);
            }
        }
    }

    @Test
    void passesSshExecThroughToolGate() throws Exception {
        ToolGate toolGate = (tool, parameters) -> tool == StandardGatedTool.SSH_EXEC
                ? java.util.Optional.of("SSH exec denied for test")
                : java.util.Optional.empty();

        try (McpRuntime runtime = new McpRuntime(
                new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir)),
                toolGate,
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null)) {
            runtime.start();

            HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp")
                    .build();

            try (McpSyncClient client = McpClient.sync(transport).build()) {
                client.initialize();
                McpSchema.CallToolResult result = client.callTool(new McpSchema.CallToolRequest(
                        "ssh_exec",
                        Map.of("sshHandle", "ssh-missing", "command", "pwd")));

                assertTrue(Boolean.FALSE.equals(result.isError()));
                @SuppressWarnings("unchecked")
                Map<String, Object> payload = (Map<String, Object>) result.structuredContent();
                assertEquals(false, payload.get("approved"));
                assertEquals("ssh_exec", payload.get("tool"));
                assertEquals("SSH exec denied for test", payload.get("message"));
            }
        }
    }

    @Test
    void returnsErrorForUnknownSshHandle() throws Exception {
        McpSchema.CallToolResult result = invokeSshExec(
                Map.of(
                        "sshHandle", "ssh-missing",
                        "command", "pwd"),
                new HandleRegistry());

        assertTrue(Boolean.TRUE.equals(result.isError()));
    }

    @Test
    void rejectsNonPositiveTimeout() throws Exception {
        McpSchema.CallToolResult result = invokeSshExec(
                Map.of(
                        "sshHandle", "ssh-missing",
                        "command", "pwd",
                        "timeoutMs", 0),
                new HandleRegistry());

        assertTrue(Boolean.TRUE.equals(result.isError()));
    }

    private static McpSchema.CallToolResult invokeSshExec(Map<String, Object> args, HandleRegistry registry)
            throws Exception {
        Method method = McpToolset.class.getDeclaredMethod("sshExec", Map.class, HandleRegistry.class);
        method.setAccessible(true);
        return (McpSchema.CallToolResult) method.invoke(null, args, registry);
    }
}