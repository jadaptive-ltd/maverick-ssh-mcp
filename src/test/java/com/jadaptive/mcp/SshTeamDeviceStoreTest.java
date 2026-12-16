package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.DeviceCredentials;
import com.sshteam.lib.hsm.SshTeamsDeviceStore;

class SshTeamDeviceStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void verifiesProductionStoreCheck() throws Exception {
        TeamsStoreCheck.run();
    }

    @Test
    void nativeBindingsFollowTheInstalledDeviceStore() throws Exception {
        try (var input = getClass().getResourceAsStream(
                "/META-INF/native-image/com.jadaptive/maverick-mcp/reachability-metadata.json")) {
            org.junit.jupiter.api.Assertions.assertNotNull(input);
            var metadata = new tools.jackson.databind.ObjectMapper().readTree(input).path("reflection");
            var bindings = new java.util.HashMap<String, tools.jackson.databind.JsonNode>();
            for (var entry : metadata) bindings.put(entry.path("type").asString(), entry);
            for (var type : com.sshteam.lib.hsm.AbstractDeviceStore.class.getDeclaredClasses()) {
                var fields = new java.util.HashSet<String>();
                for (var field : type.getDeclaredFields()) {
                    if (field.isAnnotationPresent(com.fasterxml.jackson.annotation.JsonProperty.class)) {
                        fields.add(field.getName());
                    }
                }
                if (fields.isEmpty()) continue;
                var entry = bindings.get(type.getName());
                org.junit.jupiter.api.Assertions.assertNotNull(entry, type.getName());
                for (var field : entry.path("fields")) fields.remove(field.path("name").asString());
                assertTrue(fields.isEmpty(), () -> type.getName() + " missing " + fields);
                boolean creator = false;
                for (var method : entry.path("methods")) {
                    if ("<init>".equals(method.path("name").asString())
                            && method.path("parameterTypes").isArray()
                            && method.path("parameterTypes").isEmpty()) creator = true;
                }
                assertTrue(creator, type.getName());
            }
        }
    }

    @Test
    void migratesLegacyEnrollmentAndDeviceIdentityTogether() throws Exception {
        Path legacy = tempDir.resolve(".sshteam-mcp");
        var enrolled = SshTeamsDeviceStore.forPath(legacy);
        String server = "https://sshteam.example.test";
        enrolled.initServer(server);
        enrolled.saveDpopPrivateKey(server, "{\"kty\":\"EC\"}");
        enrolled.saveCredentials(new DeviceCredentials(server, "access", "refresh", 2000000000L, "original-key-id"));
        enrolled.setDefaultServer(server);
        Files.writeString(legacy.resolve("oauth-clients.json"), "{}");

        Path destination = McpStorage.resolve(tempDir, java.util.Map.of(), null);
        assertEquals(tempDir.resolve(".maverick-ssh-mcp"), destination);
        assertEquals(destination, McpStorage.resolve(tempDir, java.util.Map.of(), null));
        assertFalse(Files.exists(legacy));
        var migrated = SshTeamsDeviceStore.forPath(destination);
        assertEquals(server, migrated.getDefaultServer().orElseThrow());
        assertEquals("original-key-id", migrated.loadCredentials(server).orElseThrow().keyId());
        assertEquals("refresh", migrated.loadCredentials(server).orElseThrow().refreshToken());
        assertEquals("{\"kty\":\"EC\"}", migrated.loadDpopPrivateKey(server));
        assertEquals("{}", Files.readString(destination.resolve("oauth-clients.json")));
    }

    @Test
    void preservesOverridesAndRejectsConflictingState() throws Exception {
        Path legacy = Files.createDirectory(tempDir.resolve(".sshteam-mcp"));
        Path current = Files.createDirectory(tempDir.resolve(".maverick-ssh-mcp"));
        Path custom = tempDir.resolve("product");
        Files.writeString(legacy.resolve("defaults.json"), "{}");

        assertEquals(legacy, McpStorage.resolve(tempDir, java.util.Map.of(), null, legacy.resolve("oauth")));
        assertEquals(legacy, McpStorage.resolve(tempDir,
                java.util.Map.of("MAVERICK_AUTH_HSM_KEYSTORE", legacy.resolve("custom.p12").toString()), null));
        assertEquals(custom, McpStorage.resolve(tempDir, java.util.Map.of("MAVERICK_MCP_STATE_DIR", custom.toString()), null));
        assertEquals(custom, McpStorage.resolve(tempDir, java.util.Map.of("MAVERICK_MCP_STATE_DIR", legacy.toString()), custom));
        Files.writeString(current.resolve("defaults.json"), "{}");
        org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException.class,
                () -> McpStorage.resolve(tempDir, java.util.Map.of(), null));
        assertTrue(Files.exists(legacy.resolve("defaults.json")));
        assertTrue(Files.exists(current.resolve("defaults.json")));
    }
    @Test
    void migratesIntoAnExistingEmptyStateDirectory() throws Exception {
        Path legacy = Files.createDirectory(tempDir.resolve(".sshteam-mcp"));
        Path current = Files.createDirectory(tempDir.resolve(".maverick-ssh-mcp"));
        Files.writeString(legacy.resolve("oauth-clients.json"), "{}");

        assertEquals(current, McpStorage.resolve(tempDir, java.util.Map.of(), null));
        assertEquals("{}", Files.readString(current.resolve("oauth-clients.json")));
        assertEquals(current, McpStorage.resolve(tempDir, java.util.Map.of(), null));
    }

}