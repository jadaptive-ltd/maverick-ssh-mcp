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