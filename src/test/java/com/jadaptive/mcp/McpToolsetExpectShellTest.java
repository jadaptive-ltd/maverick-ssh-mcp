package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class McpToolsetExpectShellTest {

    @TempDir
    Path tempDir;

    @Test
    void advertisesShellAndProcessToolsWithoutRawOrExpectTools() throws Exception {
        Set<String> expected = Set.of("shell_open", "shell_close", "shell_status", "shell_exec",
                "shell_execute_and_output", "shell_exec_with_password_prompt", "shell_open_child",
                "shell_process_request_input", "shell_process_inject_secret", "shell_process_read",
                "shell_process_write", "shell_process_status", "shell_process_cancel",
                "ssh_secret_list", "ssh_secret_create", "ssh_secret_delete");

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
                Set<String> toolNames = client.listTools().tools().stream()
                        .map(McpSchema.Tool::name)
                        .collect(Collectors.toSet());

                assertTrue(toolNames.containsAll(expected));
                assertTrue(toolNames.stream().noneMatch(name -> name.startsWith("expect_")));
                assertFalse(toolNames.contains("shell_read"));
                assertFalse(toolNames.contains("shell_write"));
                for (var tool : client.listTools().tools()) {
                    if (expected.contains(tool.name()) && tool.name().matches(
                            "shell_(exec|execute_and_output|exec_with_password_prompt|open_child)")) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> properties = (Map<String, Object>) tool.inputSchema().get("properties");
                        @SuppressWarnings("unchecked")
                        Map<String, Object> cmd = (Map<String, Object>) properties.get("cmd");
                        assertFalse(cmd.containsKey("maxLength"), tool.name());
                        assertTrue(cmd.get("description").toString().contains("4096"), tool.name());
                        assertTrue(cmd.get("description").toString().contains("SFTP"), tool.name());
                    }
                }
            }
        }
    }

    @Test
    void mapsSnakeCaseNamesToGatedTools() {
        assertEquals(StandardGatedTool.SHELL_PROCESS_WRITE,
                StandardGatedTool.fromToolName("shell_process_write").orElseThrow());
        assertTrue(StandardGatedTool.fromToolName("expectShellOpen").isEmpty());
    }

}
