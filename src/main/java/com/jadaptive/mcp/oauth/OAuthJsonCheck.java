package com.jadaptive.mcp.oauth;

import io.modelcontextprotocol.json.McpJsonMapper;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.ObjectMapper;

/** Focused check for the external MCP JSON mapper and persisted OAuth registrations. */
public final class OAuthJsonCheck {
    private OAuthJsonCheck() {}

    public static void run(McpJsonMapper mapper) throws Exception {
        Path root = Files.createTempDirectory("maverick-oauth-json-");
        try {
            var metadata = McpOAuthServlet.decodeClientMetadata(mapper, """
                    {"client_name":"Synthetic Client","redirect_uris":["https://example.invalid/callback"]}
                    """.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            require(List.of("https://example.invalid/callback").equals(metadata.get("redirect_uris")),
                    "client metadata request");
            var store = new OAuthClientStore(root, mapper);
            var client = new OAuthClient("fixture-client", "Synthetic Client",
                    Set.of(URI.create("https://client.example.invalid/callback"),
                            URI.create("http://127.0.0.1:8123/callback")));
            store.save(List.of(client));
            var encoded = Files.readAllBytes(root.resolve("oauth-clients.json"));
            var json = new ObjectMapper().readTree(encoded);
            require(json.isArray() && json.size() == 1
                    && "fixture-client".equals(json.get(0).path("client_id").asText())
                    && json.get(0).path("redirect_uris").isArray(), "persisted shape");
            var reopened = new OAuthClientStore(root, mapper).load();
            require(reopened.size() == 1 && client.equals(reopened.get("fixture-client")),
                    "OAuth reopen");
            Files.writeString(root.resolve("oauth-clients.json"), """
                    [{"client_id":"fixture-client","client_name":"Fixture","redirect_uris":[]}]
                    """);
            expectInvalid(() -> new OAuthClientStore(root, mapper).load(), "empty redirect list");
            require(Files.readString(root.resolve("oauth-clients.json")).contains("redirect_uris"),
                    "malformed registration preserved");
            Files.writeString(root.resolve("oauth-clients.json"), "null");
            expectInvalid(() -> new OAuthClientStore(root, mapper).load(), "null root");
        } finally {
            try (var paths = Files.walk(root)) {
                for (var path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }

    @FunctionalInterface
    private interface IoOperation {
        void run() throws Exception;
    }

    private static void expectInvalid(IoOperation operation, String section) throws Exception {
        try {
            operation.run();
        } catch (java.io.IOException | IllegalArgumentException expected) {
            return;
        }
        throw new IllegalStateException("Invalid OAuth JSON accepted at " + section);
    }

    private static void require(boolean passed, String section) {
        if (!passed) throw new IllegalStateException("OAuth JSON check failed at " + section);
    }
}
