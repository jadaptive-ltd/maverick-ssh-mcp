package com.jadaptive.mcp;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Map;
import tools.jackson.databind.ObjectMapper;

final class AccessJsonCheck {
    private AccessJsonCheck() {}

    static void run() throws Exception {
        Path root = Files.createTempDirectory("maverick-access-json-");
        try {
            var mapper = new ObjectMapper();
            var instance = MaverickAuth.decodeInstance("""
                    {"pid":123,"startedAt":"2030-01-01T00:00:00Z","id":"local","port":7693}
                    """);
            require(instance.path("pid").asLong() == 123 && instance.path("port").asInt() == 7693,
                    "local authentication instance");
            var store = new FileLocalAccessStore(root.resolve("access"));
            var servers = new SshServerAccess(store, () -> SshDestinationPolicy.STRICT);
            servers.add(mapper.readTree("""
                    {"alias":"Build","host":"ssh.example.invalid","port":2222,
                     "username":"fixture","password":"synthetic-password",
                     "privateKey":null,"passphrase":"synthetic-passphrase"}
                    """));
            var listed = servers.list();
            require(listed.size() == 1, "account count");
            var account = listed.getFirst();
            String grant = (String) account.get("id");
            require(grant.matches("[0-9a-f-]{36}") && "build".equals(account.get("alias"))
                    && Boolean.TRUE.equals(account.get("hasCredentials")), "account shape");
            var admin = servers.listForAdmin().getFirst();
            require(Boolean.TRUE.equals(admin.get("hasPassword"))
                    && Boolean.FALSE.equals(admin.get("hasPrivateKey"))
                    && Boolean.TRUE.equals(admin.get("hasPassphrase")), "account credential metadata");
            require(!mapper.writeValueAsString(admin).contains("synthetic-"), "admin secrets omitted");

            var reopenedServers = new SshServerAccess(new FileLocalAccessStore(root.resolve("access")));
            var target = reopenedServers.authorize("BUILD", 2222, "fixture", java.util.Set.of(grant));
            require("ssh.example.invalid".equals(target.host()) && "synthetic-password".equals(target.password())
                    && "synthetic-passphrase".equals(target.passphrase()) && target.privateKey() == null,
                    "encrypted account reopen");
            String persisted = store.read(LocalAccessStore.Section.SSH_SERVERS);
            require(!persisted.contains("synthetic-password") && !persisted.contains("synthetic-passphrase")
                    && mapper.readTree(persisted).isArray(), "encrypted account representation");
            var openServers = new SshServerAccess(
                    new FileLocalAccessStore(root.resolve("access")), () -> SshDestinationPolicy.OPEN);
            var byAlias = openServers.authorize("BUILD", null, null);
            require("fixture".equals(byAlias.username()), "Open saved username");
            require("ssh.example.invalid".equals(byAlias.host()) && byAlias.port() == 2222
                    && "synthetic-password".equals(byAlias.password()), "Open alias resolution");
            require(openServers.authorize("build", null, "fixture", java.util.Set.of()).password() == null,
                    "Open alias credential grant");
            var openTarget = openServers.authorize("SSH.EXAMPLE.INVALID.", 2222, "fixture");
            require("SSH.EXAMPLE.INVALID.".equals(openTarget.host())
                    && "synthetic-password".equals(openTarget.password()), "open raw host credentials");
            require(openServers.authorize(
                    "ssh.example.invalid", 2222, "fixture", java.util.Set.of("different")).password() == null,
                    "open token grant restriction");
            openServers.discover("DISCOVERED.EXAMPLE.INVALID.", 2200, "auto");
            int discoveredCount = openServers.list().size();
            openServers.discover("discovered.example.invalid", 2200, "auto");
            require(openServers.list().size() == discoveredCount && "127.0.0.1".equals(
                    SshServerAccess.normalizedHost("LOCALHOST.")), "account discovery");
            expectIllegalArgument(() -> openServers.add(mapper.readTree("""
                    {"alias":"duplicate","host":"SSH.EXAMPLE.INVALID.","port":2222,"username":"fixture"}
                    """)), "normalized account duplicate");

            reopenedServers.update(mapper.readTree("""
                    {"id":"GRANT","alias":"Builds","password":" "}
                    """.replace("GRANT", grant)));
            require(grant.equals(reopenedServers.list().getFirst().get("id"))
                    && "synthetic-password".equals(reopenedServers.authorize("builds", 2222, "fixture").password()),
                    "credential-preserving account update");
            String beforeFailedUpdate = store.read(LocalAccessStore.Section.SSH_SERVERS);
            expectIllegalArgument(() -> reopenedServers.update(mapper.readTree("""
                    {"id":"GRANT","clearPassword":true,"password":"conflict"}
                    """.replace("GRANT", grant))), "conflicting credential update");
            require(beforeFailedUpdate.equals(store.read(LocalAccessStore.Section.SSH_SERVERS)),
                    "failed update preservation");

            reopenedServers.update(mapper.readTree("""
                    {"id":"GRANT","host":"new.example.invalid","username":"rotated"}
                    """.replace("GRANT", grant)));
            String rotatedGrant = (String) reopenedServers.list().getFirst().get("id");
            require(!grant.equals(rotatedGrant), "identity edit grant rotation");
            var rotatedTarget = reopenedServers.authorize("builds", 2222, "rotated");
            require(rotatedTarget.password() == null && rotatedTarget.privateKey() == null
                    && rotatedTarget.passphrase() == null, "identity edit credential discard");
            expectPermissionDenied(() -> reopenedServers.authorize("builds", 2222, "rotated",
                    java.util.Set.of(grant)), "old grant rejected");

            var tokens = new DirectMcpTokens(store, reopenedServers);
            String secret = tokens.create(mapper.readTree("""
                    {"name":"CI fixture","days":30,"grants":["GRANT"]}
                    """.replace("GRANT", rotatedGrant)));
            var summary = mapper.readTree(LocalAccessCommand.tokenSummary(mapper, reopenedServers, tokens));
            require("rotated@builds".equals(summary.at("/0/allowedAccounts/0").asText()), "CLI grants");
            var access = tokens.authenticate(secret);
            require(access != null && java.util.Set.of(rotatedGrant).equals(tokens.list().getFirst().get("grants")),
                    "token authentication");
            require("new.example.invalid".equals(
                    access.gate().authorize("builds", 2222, "rotated").host()), "token grant gate");
            require(tokens.authenticate("jcb_local_invalid") == null, "invalid token");
            var reopenedTokens = new DirectMcpTokens(
                    new FileLocalAccessStore(root.resolve("access")), reopenedServers);
            require(reopenedTokens.authenticate(secret) != null
                    && !store.read(LocalAccessStore.Section.TOKENS).contains(secret), "token reopen");
            reopenedTokens.revoke(access.id());
            require(reopenedTokens.list().isEmpty(), "token revoke");

            var legacy = root.resolve("legacy-access");
            var legacyStore = new FileLocalAccessStore(legacy);
            legacyStore.write(LocalAccessStore.Section.SSH_SERVERS, null, """
                    [{"alias":"legacy","host":"legacy.example.invalid","port":22,"username":"fixture",
                      "credentials":null}]
                    """);
            var legacyRow = new SshServerAccess(legacyStore).list().getFirst();
            require(((String) legacyRow.get("id")).matches("[0-9a-f-]{36}")
                    && Boolean.FALSE.equals(legacyRow.get("hasCredentials")), "legacy account");
            var legacyAdmin = new SshServerAccess(legacyStore).listForAdmin().getFirst();
            require(Boolean.FALSE.equals(legacyAdmin.get("hasPassword"))
                    && Boolean.FALSE.equals(legacyAdmin.get("hasPrivateKey"))
                    && Boolean.FALSE.equals(legacyAdmin.get("hasPassphrase")), "legacy credential metadata");

            String tokenState = """
                    [{"id":"fixture","name":"nullable","hash":"hash","expiresAt":"2099-01-01T00:00:00Z",
                      "lastUsed":null,"grants":[]}]
                    """;
            legacyStore.write(LocalAccessStore.Section.TOKENS, null, tokenState);
            require(((String) new DirectMcpTokens(legacyStore, new SshServerAccess(legacyStore))
                    .list().getFirst().get("lastUsed")).isEmpty(), "nullable token field");
            legacyStore.write(LocalAccessStore.Section.TOKENS, tokenState, "{\"bad\":true}");
            expectFailure(() -> new DirectMcpTokens(legacyStore, new SshServerAccess(legacyStore)).list(),
                    "malformed token state");
            require("{\"bad\":true}".equals(legacyStore.read(LocalAccessStore.Section.TOKENS)),
                    "malformed token preserved");

            Map<String, String> hsm = Map.of(
                    "MAVERICK_AUTH_HSM_PROVIDER", "software",
                    "MAVERICK_AUTH_HSM_KEYSTORE", root.resolve("hsm/credentials.p12").toString(),
                    "MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD", "synthetic-keystore-password",
                    "MAVERICK_AUTH_HSM_KEY_LABEL", "json-check");
            var vault = AuthHsmConfiguration.open(hsm, root);
            var context = new SshAuthenticationBroker.CredentialContext(
                    "example.invalid", 22, "fixture", "SHA256:fixture", "");
            String key = SshAuthenticationBroker.vaultContext(context);
            require("SHA256:fixture".equals(mapper.readTree(key).get(3).asText()), "vault context");
            var entry = mapper.valueToTree(SshAuthenticationBroker.metadata("", context, "saved"));
            require("password".equals(entry.path("method").asText()), "saved credential");
            String id = vault.id(key);
            JsonCredentialFixtures.requireEncryptedRoundTrip(vault, id);
            Path vaultPath = root.resolve("auth-hsm-vault");
            String rawVault = Files.readString(vaultPath.resolve(id));
            require(!rawVault.contains("synthetic-vault-secret"), "credential vault encryption");
            var reopenedVault = AuthHsmConfiguration.open(hsm, root);
            require("synthetic-vault-secret".equals(reopenedVault.read(id).path("secret").asText()), "vault reopen");
            var managed = AuthHsmConfiguration.openManagedSecrets(hsm, root);
            var managedEntry = new ManagedSecrets.Entry("deployment", "Synthetic deployment value",
                    "fixture@EXAMPLE.INVALID:22", "ASK", true);
            managed.put(managedEntry, "synthetic-managed-secret");
            require("synthetic-managed-secret".equals(
                    managed.resolve("fixture@example.invalid:22", "deployment").value()),
                    "managed secret reopen");
            require("fixture@example.invalid:22".equals(managed.list().getFirst().account())
                    && !managed.list().getFirst().toString().contains("synthetic-managed-secret"),
                    "managed secret metadata");
            try (var files = Files.list(root.resolve("managed-secrets"))) {
                require(files.filter(path -> path.getFileName().toString().matches("[a-f0-9]{64}"))
                        .allMatch(path -> {
                            try {
                                return !Files.readString(path).contains("synthetic-managed-secret");
                            } catch (java.io.IOException failure) {
                                throw new IllegalStateException(failure);
                            }
                        }), "managed secret encryption");
            }
            expectFailureIo(() -> AuthHsmConfiguration.open(Map.of(
                    "MAVERICK_AUTH_VAULT_KEY_FILE", "legacy"), root), "legacy HSM setting");

            var malformed = root.resolve("malformed");
            var malformedStore = new FileLocalAccessStore(malformed);
            malformedStore.write(LocalAccessStore.Section.SSH_SERVERS, null, "{}");
            expectFailure(() -> new SshServerAccess(malformedStore).list(), "malformed account state");
            require("{}".equals(malformedStore.read(LocalAccessStore.Section.SSH_SERVERS)),
                    "malformed state preserved");
        } finally {
            delete(root);
        }
    }

    private static void expectFailure(Runnable operation, String section) {
        try {
            operation.run();
        } catch (IllegalStateException expected) {
            return;
        }
        throw new IllegalStateException("JSON check should have failed: " + section);
    }

    private static void expectIllegalArgument(IoOperation operation, String section) throws Exception {
        try {
            operation.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new IllegalStateException("JSON check should have failed: " + section);
    }

    private static void expectPermissionDenied(IoOperation operation, String section) throws Exception {
        try {
            operation.run();
        } catch (ToolPermissionDenied expected) {
            return;
        }
        throw new IllegalStateException("JSON check should have failed: " + section);
    }

    private static void expectFailureIo(IoOperation operation, String section) throws Exception {
        try {
            operation.run();
        } catch (java.io.IOException expected) {
            return;
        }
        throw new IllegalStateException("JSON check should have failed: " + section);
    }

    @FunctionalInterface
    private interface IoOperation {
        void run() throws Exception;
    }

    static void delete(Path root) throws Exception {
        if (!Files.exists(root)) return;
        try (var paths = Files.walk(root)) {
            for (var path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }

    static void require(boolean passed, String section) {
        if (!passed) throw new IllegalStateException("Access JSON check failed at " + section);
    }

    static final class JsonCredentialFixtures {
        private JsonCredentialFixtures() {}

        static void requireEncryptedRoundTrip(AuthCredentialVault vault, String id) throws Exception {
            var mapper = new ObjectMapper();
            vault.save(id, mapper.readTree("""
                    {"method":"password","secret":"synthetic-vault-secret","nullable":null,
                     "labels":["fixture","legacy"]}
                    """));
            require(mapper.readTree("""
                    {"method":"password","secret":"synthetic-vault-secret","nullable":null,
                     "labels":["fixture","legacy"]}
                    """).equals(vault.read(id)), "credential shape");
        }
    }
}
