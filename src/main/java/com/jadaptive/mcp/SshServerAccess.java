package com.jadaptive.mcp;

import com.jadaptive.mcp.SshConnectionGate;
import com.jadaptive.mcp.ToolPermissionDenied;
import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;

public final class SshServerAccess implements SshConnectionGate {
    private final LocalAccessStore store;
    private final java.util.function.Supplier<SshDestinationPolicy> policy;
    /** Optional endpoint controls shared by Open access and resolved account aliases. */
    public interface Inventory {
        void check(String host, int port) throws ToolPermissionDenied;
        void authenticated(String host, int port, com.sshtools.client.SshClient client) throws Exception;
    }

    private final Inventory inventory;
    private String original;
    private final ObjectMapper mapper = new ObjectMapper();
    private SoftwareEncryptionProvider encryption;

    public SshServerAccess(LocalAccessStore store) {
        this(store, () -> SshDestinationPolicy.STRICT);
    }

    public SshServerAccess(LocalAccessStore store, java.util.function.Supplier<SshDestinationPolicy> policy) {
        this(store, policy, null);
    }

    public SshServerAccess(LocalAccessStore store, java.util.function.Supplier<SshDestinationPolicy> policy,
            Inventory inventory) {
        this.inventory = inventory;
        this.store = store;
        this.policy = java.util.Objects.requireNonNull(policy);
    }

    public synchronized List<Map<String, Object>> list() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (JsonNode entry : entries()) {
            result.add(Map.of("id", grantId(entry), "alias", entry.path("alias").asText(),
                    "host", entry.path("host").asText(), "port", entry.path("port").asInt(),
                    "username", entry.path("username").asText(),
                    "hasCredentials", entry.hasNonNull("credentials")));
        }
        return result;
    }

    public synchronized void add(JsonNode input) throws Exception {
        String alias = input.path("alias").asText().strip().toLowerCase(Locale.ROOT);
        String host = input.path("host").asText().strip();
        String username = input.path("username").asText().strip();
        int port = input.path("port").asInt(22);
        if (!alias.matches("[a-z0-9][a-z0-9._-]{0,62}")
                || !host.matches("[a-zA-Z0-9:][a-zA-Z0-9.:%_-]{0,252}")
                || username.isEmpty() || username.length() > 128
                || username.codePoints().anyMatch(Character::isISOControl)
                || port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid alias, hostname, port or username.");
        }
        var entries = entries();
        for (JsonNode entry : entries) {
            if (alias.equals(entry.path("alias").asText())
                    && (!host.equalsIgnoreCase(entry.path("host").asText())
                        || port != entry.path("port").asInt()
                        || username.equals(entry.path("username").asText()))) {
                throw new IllegalArgumentException("Alias must use the same host and port with a distinct username.");
            }
        }
        if (inventory != null) inventory.check(host, port);
        var entry = entries.addObject().put("id", java.util.UUID.randomUUID().toString()).put("alias", alias).put("host", host)
                .put("port", port).put("username", username);
        var credentials = mapper.createObjectNode();
        for (String field : List.of("password", "privateKey", "passphrase")) {
            String value = input.path(field).asText();
            if (!value.isEmpty()) credentials.put(field, value);
        }
        if (!credentials.isEmpty()) {
            entry.put("credentials", encryption().encrypt(mapper.writeValueAsString(credentials)));
        }
        save(entries);
    }

    public synchronized void remove(String alias, String username) throws java.io.IOException {
        var entries = entries();
        for (int index = 0; index < entries.size(); index++) {
            var entry = entries.get(index);
            if (alias.equalsIgnoreCase(entry.path("alias").asText()) && username.equals(entry.path("username").asText())) {
                entries.remove(index);
                save(entries);
                return;
            }
        }
    }

    @Override
    public boolean allowsUnmanagedIo() {
        return false;
    }

    @Override
    public synchronized Target authorize(String alias, Integer port, String username) throws ToolPermissionDenied {
        return authorize(alias, port, username, null);
    }

    public synchronized Target authorize(String alias, Integer port, String username, java.util.Set<String> grants)
            throws ToolPermissionDenied {
        var target = resolve(alias, port, username, grants);
        if (inventory != null) inventory.check(target.host(), target.port());
        return target;
    }

    @Override
    public synchronized void authenticated(Target target, com.sshtools.client.SshClient client) throws Exception {
        if (inventory != null) inventory.authenticated(target.host(), target.port(), client);
    }

    private Target resolve(String alias, Integer port, String username, java.util.Set<String> grants)
            throws ToolPermissionDenied {
        SshDestinationPolicy selected = policy.get();
        if (selected == SshDestinationPolicy.OPEN) {
            return new Target(alias, port == null ? 22 : port, null, null, null);
        }
        for (JsonNode entry : entries()) {
            if (grants != null && !grants.contains(grantId(entry))) continue;
            if (!entry.path("alias").asText().equalsIgnoreCase(alias)
                    || !entry.path("username").asText().equals(username)) continue;
            int configuredPort = entry.path("port").asInt();
            if (port != null && port != configuredPort) break;
            String host = entry.path("host").asText();
            if (selected == SshDestinationPolicy.LOCALHOST) {
                host = SshDestinationPolicy.loopbackAddress(host);
            }
            try {
                JsonNode credentials = entry.hasNonNull("credentials")
                        ? mapper.readTree(encryption().decrypt(entry.path("credentials").asText()))
                        : mapper.createObjectNode();
                return new Target(host, configuredPort,
                        credentials.path("password").asText(null), credentials.path("privateKey").asText(null),
                        credentials.path("passphrase").asText(null));
            } catch (Exception exception) {
                throw new ToolPermissionDenied("Could not unlock the node's SSH credentials");
            }
        }
        throw new ToolPermissionDenied("SSH server alias, port or username is not allowed");
    }

    private static String grantId(JsonNode entry) {
        if (entry.hasNonNull("id")) {
            return entry.path("id").asText();
        }
        String legacy = entry.path("alias").asText() + "\0" + entry.path("host").asText()
                + "\0" + entry.path("port").asInt() + "\0" + entry.path("username").asText();
        return java.util.UUID.nameUUIDFromBytes(legacy.getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
    }

    private SoftwareEncryptionProvider encryption() throws java.io.IOException {
        if (encryption == null) {
            encryption = store.newSshEncryptionProvider();
        }
        return encryption;
    }

    private ArrayNode entries() {
        String value = original = store.read(LocalAccessStore.Section.SSH_SERVERS);
        if (value == null) return mapper.createArrayNode();
        if (mapper.readTree(value) instanceof ArrayNode entries) return entries;
        throw new IllegalStateException("Invalid SSH server configuration");
    }

    private void save(ArrayNode entries) throws java.io.IOException {
        String value = mapper.writeValueAsString(entries);
        store.write(LocalAccessStore.Section.SSH_SERVERS, original, value);
    }
}
