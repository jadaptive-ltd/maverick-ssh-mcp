package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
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
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

class McpToolDescriptionsContractTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
    };
    private static final Map<String, String> BASELINE_SCHEMAS = Map.of(
            "get_version", """
                    {"type":"object","properties":{}}
                    """,
            "ssh_connect", """
                    {"type":"object","required":["host","username"],"additionalProperties":false,"properties":{"host":{"type":"string"},"port":{"type":"integer"},"username":{"type":"string"},"connectTimeoutMs":{"type":"integer","default":30000},"idleConnectionTimeoutSeconds":{"type":"integer","minimum":0},"confirm":{"type":"boolean","default":false}}}
                    """,
            "socket_open", """
                    {"type":"object","required":["host","port"],"properties":{"host":{"type":"string"},"port":{"type":"integer"},"connectTimeoutMs":{"type":"integer","default":30000},"options":{"type":"object","properties":{"tcpNoDelay":{"type":"boolean"},"keepAlive":{"type":"boolean"},"reuseAddress":{"type":"boolean"},"oobInline":{"type":"boolean"},"sendBufferSize":{"type":"integer"},"receiveBufferSize":{"type":"integer"},"soTimeoutMs":{"type":"integer"},"lingerSeconds":{"type":"integer"},"trafficClass":{"type":"integer"}}}}}
                    """,
            "shell_process_request_input", """
                    {"type":"object","required":["processHandle"],"additionalProperties":false,"properties":{
                      "processHandle":{"type":"string"},"title":{"type":"string","maxLength":100},
                      "description":{"type":"string","maxLength":512},"inputLabel":{"type":"string","maxLength":100},
                      "links":{"type":"array","maxItems":3,"items":{"type":"object","required":["label","url"],"additionalProperties":false,
                        "properties":{"label":{"type":"string","maxLength":80},"url":{"type":"string","maxLength":4096}}}},
                      "displayFields":{"type":"array","minItems":1,"maxItems":8,"items":{"oneOf":[
                        {"type":"object","required":["type","value"],"additionalProperties":false,"properties":{"type":{"type":"string","const":"text"},"value":{"type":"string","maxLength":512}}},
                        {"type":"object","required":["type","label","url"],"additionalProperties":false,"properties":{"type":{"type":"string","const":"link"},"label":{"type":"string","maxLength":80},"url":{"type":"string","maxLength":4096}}}
                      ]}},
                      "sensitive":{"type":"boolean","enum":[true]},"eol":{"type":"string","enum":["NONE","LF","CR","CRLF"],"default":"LF"},
                      "timeoutSeconds":{"type":"integer","minimum":5,"maximum":300},"confirm":{"type":"boolean"}}}
                    """,
            "sftp_file_open", """
                    {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"read":{"type":"boolean","default":true},"write":{"type":"boolean","default":false},"create":{"type":"boolean","default":false},"truncate":{"type":"boolean","default":false},"append":{"type":"boolean","default":false}}}
                    """);

    @TempDir
    Path tempDir;

    @Test
    void everyListedInputPropertyHasDescriptionWithoutSchemaDrift() throws Exception {
        checkInventory(false);
    }

    @Test
    void bridgeRegistrationInputsAreDocumented() throws Exception {
        checkInventory(true);
    }

    private void checkInventory(boolean bridge) throws Exception {
        Path stateDirectory = tempDir.resolve(bridge ? "bridge" : "direct");
        Files.createDirectories(stateDirectory);
        try (McpRuntime runtime = new McpRuntime(
                new SshTeamsService(SshTeamsDeviceStore.forPath(stateDirectory)),
                new DumbToolGate(),
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null,
                false,
                null,
                null,
                stateDirectory,
                false)) {
            if (bridge) {
                runtime.useBridgeTools();
            }
            runtime.start();

            var transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp")
                    .build();

            try (McpSyncClient client = McpClient.sync(transport).build()) {
                var instructions = client.initialize().instructions();
                assertTrue(instructions.contains("polls for external approval"));
                assertTrue(instructions.contains("For fresh input use shell_process_request_input"));
                assertTrue(instructions.contains("shell_process_inject_secret"));
                assertTrue(instructions.contains("ssh_secret_create"));
                List<McpSchema.Tool> tools = client.listTools().tools();
                assertFalse(tools.isEmpty());

                Map<String, McpSchema.Tool> toolsByName = tools.stream().collect(
                        java.util.stream.Collectors.toMap(McpSchema.Tool::name, tool -> tool));
                for (McpSchema.Tool tool : tools) {
                    assertDescriptions(tool.name(), schemaMap(tool.inputSchema()));
                }

                for (String old : List.of("shell_request_input", "ssh_auth_complete", "ssh_auth_status",
                        "ssh_auth_cancel", "ssh_approval_complete")) assertFalse(toolsByName.containsKey(old));
                assertTrue(toolsByName.containsKey("secure_relay_form"));
                assertFalse(toolsByName.get("secure_relay_form").annotations().readOnlyHint());
                var exec = toolsByName.get("shell_exec");
                assertFalse(schemaMap(exec.inputSchema()).toString().contains("secureInput"));
                assertTrue(exec.description().contains("shell_process_request_input"));
                assertTrue(exec.description().contains("polls for external approval"));
                assertTrue(toolsByName.get("shell_process_request_input").description()
                        .contains("Never request a dummy acknowledgement"));
                assertTrue(toolsByName.get("ssh_exec").description().contains("Default to shell_open"));
                var input = toolsByName.get("shell_process_input_complete").annotations();
                assertTrue(input.readOnlyHint());
                assertFalse(input.destructiveHint());
                assertFalse(input.openWorldHint());
                assertFalse(toolsByName.get("ssh_operation_cancel").annotations().readOnlyHint());
                var connection = toolsByName.get("ssh_connect_complete").annotations();
                assertTrue(connection.readOnlyHint());
                assertFalse(connection.destructiveHint());
                assertFalse(connection.openWorldHint());
                var operation = toolsByName.get("ssh_operation_status").annotations();
                assertTrue(operation.readOnlyHint());
                assertFalse(operation.destructiveHint());
                assertFalse(operation.openWorldHint());
                if (bridge) {
                    assertFalse(toolsByName.containsKey("socket_open"));
                    McpSchema.Tool registrationPoll = toolsByName.get("sshteam_register_poll");
                    assertTrue(registrationPoll != null, "Missing bridge registration poll tool");
                    @SuppressWarnings("unchecked")
                    Map<String, Object> registrationProperties = (Map<String, Object>) schemaMap(
                            registrationPoll.inputSchema()).get("properties");
                    assertEquals(java.util.Set.of("registrationId"), registrationProperties.keySet());
                }
                else {
                    for (Map.Entry<String, String> baseline : BASELINE_SCHEMAS.entrySet()) {
                        McpSchema.Tool tool = toolsByName.get(baseline.getKey());
                        assertTrue(tool != null, () -> "Missing baseline tool " + baseline.getKey());
                        Object actual = stripDescriptions(schemaMap(tool.inputSchema()));
                        Object expected = stripDescriptions(schemaMap(McpToolsetHelpers.jsonSchema(baseline.getValue())));
                        assertEquals(expected, actual, () -> "Schema drift for " + baseline.getKey());
                    }
                }
            }
        }
    }

    private static Map<String, Object> schemaMap(Object schema) throws Exception {
        return MAPPER.readValue(MAPPER.writeValueAsBytes(schema), MAP_TYPE);
    }

    private static void assertDescriptions(String path, Object value) {
        if (value instanceof Map<?, ?> object) {
            if (object.get("properties") instanceof Map<?, ?> properties) {
                for (Map.Entry<?, ?> entry : properties.entrySet()) {
                    String propertyPath = path + "." + entry.getKey();
                    if (!(entry.getValue() instanceof Map<?, ?> definition)) {
                        throw new AssertionError("Property schema is not an object: " + propertyPath);
                    }
                    Object description = definition.get("description");
                    assertTrue(description instanceof String text && !text.isBlank(),
                            () -> "Missing input property description: " + propertyPath);
                    assertDescriptions(propertyPath, definition);
                }
            }
            if (object.get("items") != null) {
                assertDescriptions(path + "[]", object.get("items"));
            }
            for (Map.Entry<?, ?> entry : object.entrySet()) {
                if (!"properties".equals(entry.getKey()) && !"items".equals(entry.getKey())
                        && (entry.getValue() instanceof Map<?, ?> || entry.getValue() instanceof List<?>)) {
                    assertDescriptions(path + "." + entry.getKey(), entry.getValue());
                }
            }
        }
        if (value instanceof List<?> list) {
            for (int index = 0; index < list.size(); index++) {
                assertDescriptions(path + "[" + index + "]", list.get(index));
            }
        }
    }

    private static Object stripDescriptions(Object value) {
        if (value instanceof Map<?, ?> object) {
            Map<String, Object> stripped = new LinkedHashMap<>();
            object.forEach((key, child) -> {
                // A property named "description" is itself a schema, not metadata.
                if (!"description".equals(key) || !(child instanceof String)) {
                    stripped.put(String.valueOf(key), stripDescriptions(child));
                }
            });
            return stripped;
        }
        if (value instanceof List<?> list) {
            List<Object> stripped = new ArrayList<>(list.size());
            list.forEach(child -> stripped.add(stripDescriptions(child)));
            return stripped;
        }
        return value;
    }
}
