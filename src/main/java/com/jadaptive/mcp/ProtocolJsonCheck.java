package com.jadaptive.mcp;

import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.TypeRef;
import io.modelcontextprotocol.spec.McpSchema;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.ObjectMapper;

final class ProtocolJsonCheck {
    private ProtocolJsonCheck() {}

    static void run(McpJsonMapper protocol) throws Exception {
        var mapper = new ObjectMapper();
        var schema = McpToolsetHelpers.jsonSchema("""
                {"type":"object","properties":{"command":{"type":"string"},
                  "options":{"type":"array","items":{"type":"string"}},
                  "nullable":{"type":["string","null"]}},
                 "required":["command"],"additionalProperties":false,
                 "$defs":{"mode":{"enum":["direct","shell"]}}}
                """);
        var tool = McpToolsetHelpers.tool("fixture_json", "synthetic", """
                {"type":"object","properties":{"value":{"type":"string"}},"required":["value"]}
                """);
        var schemaJson = mapper.readTree(protocol.writeValueAsBytes(schema));
        require("object".equals(schemaJson.path("type").asText())
                && schemaJson.path("properties").has("nullable")
                && "command".equals(schemaJson.path("required").get(0).asText())
                && schemaJson.path("additionalProperties").isBoolean()
                && schemaJson.path("$defs").has("mode"), "schema shape");
        var toolJson = mapper.readTree(protocol.writeValueAsBytes(tool));
        require("fixture_json".equals(toolJson.path("name").asText())
                && toolJson.at("/inputSchema/required/0").asText().equals("value"), "tool schema");

        var request = new McpSchema.CallToolRequest("fixture_json", Map.of(
                "command", "echo fixture", "options", List.of("--safe"), "nullable", ""));
        var requestJson = mapper.readTree(protocol.writeValueAsBytes(request));
        require("fixture_json".equals(requestJson.path("name").asText())
                && requestJson.at("/arguments/options/0").asText().equals("--safe"),
                "protocol request");
        var parsedRequest = protocol.readValue(protocol.writeValueAsBytes(request),
                new TypeRef<McpSchema.CallToolRequest>() {});
        require(parsedRequest.name().equals("fixture_json")
                && "echo fixture".equals(parsedRequest.arguments().get("command")), "protocol request read");

        var resultPayload = new java.util.LinkedHashMap<String, Object>();
        resultPayload.put("nullable", null);
        resultPayload.put("items", List.of(Map.of("id", 7, "allowed", true)));
        var result = McpToolsetHelpers.ok(resultPayload);
        var resultJson = mapper.readTree(protocol.writeValueAsBytes(result));
        require(resultJson.path("isError").isBoolean() && !resultJson.path("isError").asBoolean()
                && resultJson.at("/structuredContent/nullable").isNull()
                && resultJson.at("/structuredContent/items/0/allowed").asBoolean(), "protocol result");
        var parsedResult = protocol.readValue(protocol.writeValueAsBytes(result),
                new TypeRef<McpSchema.CallToolResult>() {});
        require(Boolean.FALSE.equals(parsedResult.isError())
                && parsedResult.structuredContent() instanceof Map<?, ?> payload
                && payload.containsKey("items"), "protocol result read");

        var denied = McpToolsetHelpers.error("denied");
        var deniedJson = mapper.readTree(protocol.writeValueAsBytes(denied));
        require(deniedJson.path("isError").asBoolean()
                && "denied".equals(deniedJson.path("content").get(0).path("text").asText()), "denied result");
        expectMalformedSchema();
        require("0.10.0".equals(UpdateService.versionFromJson("{\"version\":\"0.10.0\"}"))
                && UpdateService.versionFromJson("{\"version\":null}") == null, "update cache");
        expectUpdateFailure();
    }

    private static void expectMalformedSchema() {
        try {
            McpToolsetHelpers.jsonSchema("{\"properties\":[]}");
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new IllegalStateException("Malformed schema was accepted");
    }

    private static void expectUpdateFailure() throws Exception {
        try {
            UpdateService.versionFromJson("{");
        } catch (tools.jackson.core.JacksonException expected) {
            return;
        }
        throw new IllegalStateException("Malformed update cache was accepted");
    }

    private static void require(boolean passed, String section) {
        if (!passed) throw new IllegalStateException("Protocol JSON check failed at " + section);
    }
}
