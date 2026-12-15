package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;

class ScopedMcpBearerTokensTest {
    @TempDir
    Path directory;

    @Test
    void rejectsTheOldStaticTokenAndSeparatesDirectMcpSessions() throws Exception {
        try (var runtime = new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(directory)),
                null, McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", "legacy-token")) {
            var tokens = new ConcurrentHashMap<String, McpRuntime.DirectBearerAccess>();
            var expires = Instant.now().plusSeconds(600);
            SshConnectionGate gate = (host, port, user) -> { throw new ToolPermissionDenied("No grant"); };
            tokens.put("first", new McpRuntime.DirectBearerAccess("first-id", expires, gate));
            tokens.put("second", new McpRuntime.DirectBearerAccess("second-id", expires, gate));
            runtime.setDirectBearerTokens(tokens::get);
            runtime.start();
            URI uri = URI.create("http://127.0.0.1:" + runtime.httpPort() + "/mcp");
            String initialize = """
                    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                      "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}
                    """;
            assertEquals(401, request(uri, "legacy-token", null, initialize).statusCode());
            var first = request(uri, "first", null, initialize);
            var second = request(uri, "second", null, initialize);
            assertEquals(200, first.statusCode(), first.body());
            assertEquals(200, second.statusCode(), second.body());
            String firstSession = first.headers().firstValue("Mcp-Session-Id").orElseThrow();
            String secondSession = second.headers().firstValue("Mcp-Session-Id").orElseThrow();
            assertNotEquals(firstSession, secondSession);
            String list = """
                    {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
                    """;
            assertEquals(404, request(uri, "second", firstSession, list).statusCode());
            assertEquals(200, request(uri, "first", firstSession, list).statusCode());

            tokens.remove("first");
            runtime.revokeDirectBearerToken("first-id");
            assertEquals(401, request(uri, "first", firstSession, list).statusCode());
            assertEquals(200, request(uri, "second", secondSession, list).statusCode());
        }
    }

    private HttpResponse<String> request(URI uri, String token, String session, String body) throws Exception {
        var request = HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + token)
                .header("Accept", "application/json, text/event-stream")
                .header("Content-Type", "application/json")
                .header("MCP-Protocol-Version", "2025-11-25");
        if (session != null) request.header("Mcp-Session-Id", session);
        return HttpClient.newHttpClient().send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
