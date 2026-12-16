package com.jadaptive.mcp;

import com.sshteam.lib.DeviceCredentials;
import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Comparator;

/** Exercise the installed Jackson and HSM providers with disposable data only. */
public final class TeamsStoreCheck {
    private TeamsStoreCheck() {}

    public static void run() throws IOException {
        var root = Files.createTempDirectory("ssh-teams-check-");
        try {
            String server = "https://teams.example.invalid";
            var store = SshTeamsDeviceStore.forPath(root);
            Files.writeString(root.resolve("defaults.json"), """
                    {"defaultServer":"https://teams.example.invalid"}
                    """);
            require(server.equals(store.getDefaultServer().orElseThrow()), "legacy default");
            store.initServer(server);
            var config = root.resolve("teams.example.invalid/config.json");
            Files.writeString(config, """
                    {"serverUrl":"https://teams.example.invalid","accessToken":"test-access",
                     "refreshToken":"test-refresh","accessTokenExpiresAt":4102444800,"keyId":"fixture"}
                    """);
            DeviceCredentials original = store.loadCredentials(server).orElseThrow();
            require("test-access".equals(original.accessToken()) && "test-refresh".equals(original.refreshToken())
                    && original.accessTokenExpiresAt() == 4102444800L, "legacy credentials");
            store.saveCredentials(original);
            store.setDefaultServer(server);
            store.saveDpopPrivateKey(server, "synthetic-proof-key");
            String raw = Files.readString(config);
            require(raw.contains("enc::") && !raw.contains("test-access") && !raw.contains("test-refresh"), "encryption");
            var reopened = SshTeamsDeviceStore.forPath(root);
            require("synthetic-proof-key".equals(reopened.loadDpopPrivateKey(server)), "proof key");
            var loaded = reopened.loadCredentials(server).orElseThrow();
            require(original.refreshToken().equals(loaded.refreshToken())
                    && original.accessToken().equals(loaded.accessToken()), "reopen");
            var rows = new SshTeamsService(reopened).listRegistrations(null);
            require(rows.size() == 1 && Boolean.TRUE.equals(rows.getFirst().get("registered"))
                    && Boolean.TRUE.equals(rows.getFirst().get("default"))
                    && "fixture".equals(rows.getFirst().get("keyId"))
                    && server.equals(rows.getFirst().get("server")), "registration status");
        } catch (Exception failure) {
            throw new IOException("SSH Teams device store check failed", failure);
        } finally {
            try (var paths = Files.walk(root)) {
                for (var path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }

    private static void require(boolean passed, String stage) {
        if (!passed) throw new IllegalStateException("SSH Teams store check failed at " + stage);
    }
}
