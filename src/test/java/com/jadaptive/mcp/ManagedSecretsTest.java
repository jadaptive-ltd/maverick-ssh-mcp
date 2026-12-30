package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ManagedSecretsTest {
    @TempDir Path directory;

    @Test void persistsEncryptedMetadataWithoutExposingValues() throws Exception {
        var vault = new ManagedSecrets(directory.resolve("vault"), encryption());
        var global = new ManagedSecrets.Entry("api-token", "Deployment token", "", "ASK", true);
        var account = new ManagedSecrets.Entry("database", "Production database", "Build@DB.EXAMPLE:2222",
                "ALLOW", true);
        vault.put(global, "synthetic-global-value");
        vault.put(account, "synthetic-account-value");

        assertEquals(List.of(global, new ManagedSecrets.Entry("database", "Production database",
                "Build@db.example:2222", "ALLOW", true)), vault.list());
        assertEquals("synthetic-global-value", vault.resolve("Build@db.example:2222", "api-token").value());
        assertEquals("synthetic-account-value", vault.resolve("Build@DB.EXAMPLE:2222", "database").value());
        try (var files = Files.list(directory.resolve("vault"))) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                String persisted = Files.readString(file);
                assertFalse(persisted.contains("synthetic-"));
                assertFalse(persisted.contains("Deployment token"));
            }
        }
    }

    @Test void exactAccountCanShadowGlobalWithDisabledOrDeny() throws Exception {
        var vault = new ManagedSecrets(directory.resolve("vault"), encryption());
        var global = new ManagedSecrets.Entry("token", "Global", "", "ALLOW", true);
        vault.put(global, "global-value");
        vault.put(new ManagedSecrets.Entry("token", "Blocked", "user@example.invalid:22", "DENY", true),
                "shadow-value");
        assertEquals("DENY", vault.resolve("user@EXAMPLE.INVALID:22", "token").entry().policy());

        vault.put(new ManagedSecrets.Entry("token", "Disabled", "user@example.invalid:22", "ALLOW", false),
                "disabled-value");
        var selected = vault.resolve("user@example.invalid:22", "token");
        assertFalse(selected.entry().enabled());
        assertEquals("global-value", vault.resolve("other@example.invalid:22", "token").value());
    }

    @Test void rejectsDangerousEnvironmentAndPrivilegeHopSelections() throws Exception {
        var vault = new ManagedSecrets(directory.resolve("vault"), encryption());
        vault.put(new ManagedSecrets.Entry("token", "", "", "ALLOW", true), "value");
        var direct = new ExecutionContext("shell", "ssh", "example.invalid", 22, "user",
                "Linux", List.of(), true);
        assertThrows(IllegalArgumentException.class, () -> ManagedSecretTools.selection(vault, direct,
                Map.of("secrets", Map.of("PATH", "token"))));
        assertThrows(IllegalArgumentException.class, () -> ManagedSecretTools.selection(vault, direct,
                Map.of("secrets", Map.of("PWD", "token"))));
        assertThrows(IllegalArgumentException.class, () -> ManagedSecretTools.selection(vault,
                new ExecutionContext("shell", "ssh", "example.invalid", 22, "user",
                        "Linux", List.of("sudo -i"), true),
                Map.of("secrets", Map.of("TOKEN", "token"))));
    }

    @Test void validatesAndNormalizesOnlyTheHost() {
        assertEquals("Build@example.invalid:2222",
                ManagedSecrets.normalizeAccount("Build@EXAMPLE.INVALID:2222"));
        assertEquals("user@[2001:db8::1]:22",
                ManagedSecrets.normalizeAccount("user@[2001:DB8::1]:22"));
        assertThrows(IllegalArgumentException.class,
                () -> ManagedSecrets.normalizeAccount("user@example.invalid/path:22"));
        assertThrows(IllegalArgumentException.class,
                () -> ManagedSecrets.normalizeAccount("user@[example.invalid]:22"));
    }

    @Test void putIfAbsentPreventsOverwriteAndRecheckDetectsReplacement() throws Exception {
        var vault = new ManagedSecrets(directory.resolve("vault"), encryption());
        var entry = new ManagedSecrets.Entry("token", "", "", "ASK", true);
        assertTrue(vault.putIfAbsent(entry, "first"));
        assertFalse(vault.putIfAbsent(entry, "second"));
        var selected = vault.resolve("", "token");
        assertTrue(vault.unchanged("", "token", selected));
        vault.put(entry, "replacement");
        assertFalse(vault.unchanged("", "token", selected));
        assertEquals("replacement", vault.resolve("", "token").value());
    }

    @Test void unavailableEncryptionFailsBeforeCreatingVault() {
        var provider = encryption();
        var unavailable = new com.jadaptive.hsm.encrypt.HsmEncryptionProvider() {
            public int priority() { return 0; }
            public String encrypt(String value) throws Exception { throw new IOException("offline"); }
            public String decrypt(String value) throws Exception { throw new IOException("offline"); }
        };
        assertThrows(IOException.class, () -> new ManagedSecrets(directory.resolve("unavailable"), unavailable));
        assertFalse(Files.exists(directory.resolve("unavailable")));
        assertNotNull(provider);
    }

    static com.jadaptive.hsm.encrypt.HsmEncryptionProvider encryption() {
        return new com.jadaptive.hsm.encrypt.HsmEncryptionProvider() {
            public int priority() { return 0; }
            public String encrypt(String value) {
                return Base64.getEncoder().encodeToString(value.getBytes());
            }
            public String decrypt(String value) {
                return new String(Base64.getDecoder().decode(value));
            }
        };
    }
}
