package com.jadaptive.mcp;

import com.jadaptive.mcp.SshConnectionGate;
import com.jadaptive.mcp.ToolPermissionDenied;
import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.WeakHashMap;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

public final class SshServerAccess implements SshConnectionGate {
    private static final Object SSH_TEAMS_AUTHENTICATED = new Object();
    private static final Map<com.sshtools.common.ssh.SshConnection, Object> SSH_TEAMS_CONNECTIONS =
            Collections.synchronizedMap(new WeakHashMap<>());
    private final LocalAccessStore store;
    private final java.util.function.Supplier<SshDestinationPolicy> policy;
    /** Optional endpoint controls shared by Open access and resolved account aliases. */
    public interface Inventory {
        void check(String host, int port) throws ToolPermissionDenied;
        default void check(String host, int port, String username) throws ToolPermissionDenied {
            check(host, port);
        }
        default void checkAccount(String host, int port, String username) throws ToolPermissionDenied {
            check(host, port, username);
        }
        default Trust trust(String host, int port, String username) { return null; }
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

    public synchronized List<Map<String, Object>> listForAdmin() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (JsonNode entry : entries()) {
            JsonNode credentials;
            try {
                credentials = credentials(entry);
            } catch (Exception ex) {
                throw new IllegalStateException("Cannot read stored SSH credentials.", ex);
            }
            var row = new HashMap<String, Object>();
            row.put("id", grantId(entry));
            row.put("trustedHostKeys", entry.get("trustedHostKeys") instanceof ArrayNode keys
                    ? keys : mapper.createArrayNode());
            row.put("alias", entry.path("alias").asText());
            row.put("host", entry.path("host").asText());
            row.put("port", entry.path("port").asInt());
            row.put("username", entry.path("username").asText());
            row.put("hasCredentials", entry.hasNonNull("credentials"));
            row.put("hasPassword", hasCredential(credentials, "password"));
            row.put("hasPrivateKey", hasCredential(credentials, "privateKey"));
            row.put("hasPassphrase", hasCredential(credentials, "passphrase"));
            result.add(row);
        }
        return result;
    }

    public synchronized void add(JsonNode input) throws Exception {
        addVerified(input, null);
    }

    public synchronized void addVerified(JsonNode input, ObjectNode key) throws Exception {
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
            if (sameIdentity(entry, host, port, username)) {
                throw new IllegalArgumentException("An SSH account already exists for this host, port and username.");
            }
            if (alias.equals(entry.path("alias").asText())
                    && (!normalizedHost(host).equals(normalizedHost(entry.path("host").asText()))
                        || port != entry.path("port").asInt()
                        || username.equals(entry.path("username").asText()))) {
                throw new IllegalArgumentException("Alias must use the same host and port with a distinct username.");
            }
        }
        if (inventory != null) inventory.checkAccount(host, port, username);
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
        if (key != null) entry.putArray("trustedHostKeys").add(key);
        save(entries);
    }

    public synchronized void update(JsonNode input) throws Exception {
        updateVerified(input, null);
    }

    public synchronized void updateVerified(JsonNode input, ObjectNode key) throws Exception {
        String id = input.path("id").asText();
        if (id.isBlank()) throw new IllegalArgumentException("An SSH account id is required.");

        var entries = entries();
        ObjectNode selected = null;
        String selectedId = null;
        for (JsonNode candidate : entries) {
            String candidateId = grantId(candidate);
            if (id.equals(candidateId)) {
                if (!(candidate instanceof ObjectNode object)) {
                    throw new IllegalStateException("Invalid SSH server configuration");
                }
                selected = object;
                selectedId = candidateId;
                break;
            }
        }
        if (selected == null) throw new IllegalArgumentException("Unknown SSH account id.");

        String alias = (input.has("alias") ? input.path("alias").asText() : selected.path("alias").asText())
                .strip().toLowerCase(Locale.ROOT);
        String host = input.has("host") ? input.path("host").asText().strip() : selected.path("host").asText();
        String username = input.has("username") ? input.path("username").asText().strip()
                : selected.path("username").asText();
        int port = input.has("port") ? input.path("port").asInt() : selected.path("port").asInt();
        validate(alias, host, port, username);

        boolean endpointChanged = !normalizedHost(host).equals(normalizedHost(selected.path("host").asText()))
                || port != selected.path("port").asInt();
        boolean identityChanged = endpointChanged || !username.equals(selected.path("username").asText());
        for (JsonNode candidate : entries) {
            if (candidate == selected) continue;
            if (sameIdentity(candidate, host, port, username)) {
                throw new IllegalArgumentException("An SSH account already exists for this host, port and username.");
            }
            if (alias.equals(candidate.path("alias").asText())
                    && (!normalizedHost(host).equals(normalizedHost(candidate.path("host").asText()))
                        || port != candidate.path("port").asInt()
                        || username.equals(candidate.path("username").asText()))) {
                throw new IllegalArgumentException("Alias must use the same host and port with a distinct username.");
            }
        }
        if (identityChanged && inventory != null) inventory.checkAccount(host, port, username);

        for (String field : List.of("password", "privateKey", "passphrase")) {
            String flag = "clear" + Character.toUpperCase(field.charAt(0)) + field.substring(1);
            if (input.has(flag) && !input.path(flag).isBoolean()) {
                throw new IllegalArgumentException(flag + " must be a boolean.");
            }
            if (input.path(flag).asBoolean(false) && !input.path(field).asText().isBlank()) {
                throw new IllegalArgumentException("Cannot set and clear " + field + " in the same update.");
            }
        }

        JsonNode previousCredentials = identityChanged ? mapper.createObjectNode() : credentials(selected);
        var updatedCredentials = mapper.createObjectNode();
        for (String field : List.of("password", "privateKey", "passphrase")) {
            String flag = "clear" + Character.toUpperCase(field.charAt(0)) + field.substring(1);
            String supplied = input.path(field).asText();
            if (!supplied.isBlank()) {
                updatedCredentials.put(field, supplied);
            } else if (!input.path(flag).asBoolean(false) && previousCredentials.hasNonNull(field)) {
                updatedCredentials.set(field, previousCredentials.get(field));
            }
        }

        if (identityChanged) selected.remove("trustedHostKeys");
        if (key != null) selected.putArray("trustedHostKeys").add(key);
        selected.put("id", identityChanged ? java.util.UUID.randomUUID().toString() : selectedId);
        selected.put("alias", alias).put("host", host).put("port", port).put("username", username);
        if (updatedCredentials.isEmpty()) {
            selected.remove("credentials");
        } else {
            selected.put("credentials", encryption().encrypt(mapper.writeValueAsString(updatedCredentials)));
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
        if (username != null && (username.isBlank() || !username.equals(username.strip()))) {
            throw new ToolPermissionDenied("Invalid SSH username");
        }
        var selected = policy.get();
        var accounts = entries();
        if (username == null) {
            var saved = savedAccount(accounts, selected, alias, port, grants);
            username = saved.path("username").asText();
            port = saved.path("port").asInt();
            // A literal endpoint wins in OPEN even when that account is outside the caller's grants.
            // Never let inference redirect a permitted alias to a different account.
            if (selected == SshDestinationPolicy.OPEN) {
                for (JsonNode entry : accounts) {
                    if (entry != saved && sameIdentity(entry, alias, port, username))
                        throw new ToolPermissionDenied("Ambiguous SSH destination. Specify the saved hostname and username.");
                }
            }
        }
        Target target = resolve(accounts, selected, alias, port, username, grants);
        if (inventory != null) inventory.check(target.host(), target.port(), username);
        return new Target(target.host(), target.port(), target.password(), target.privateKey(),
                target.passphrase(), inventory == null ? null : inventory.trust(target.host(), target.port(), username),
                username);
    }

    private static JsonNode savedAccount(ArrayNode accounts, SshDestinationPolicy selected, String alias,
            Integer port, java.util.Set<String> grants) throws ToolPermissionDenied {
        JsonNode match = null;
        for (JsonNode entry : accounts) {
            boolean named = entry.path("alias").asText().equalsIgnoreCase(alias)
                    && (port == null || port == entry.path("port").asInt());
            boolean literal = selected == SshDestinationPolicy.OPEN
                    && entry.path("port").asInt() == (port == null ? 22 : port)
                    && normalizedHost(alias).equals(normalizedHost(entry.path("host").asText()));
            if (!named && !literal) continue;
            if (grants != null && !grants.contains(grantId(entry))) continue;
            if (match != null) throw new ToolPermissionDenied("Multiple SSH accounts match. Specify username.");
            match = entry;
        }
        if (match == null || match.path("username").asText().isBlank()) throw new ToolPermissionDenied(
                "No matching saved SSH account. Check the alias or specify username for a permitted host.");
        return match;
    }

    public synchronized void discover(String host, int port, String username) throws Exception {
        discover(host, port, username, null);
    }

    public synchronized void discover(String host, int port, String username, ObjectNode key) throws Exception {
        String rawHost = Objects.requireNonNull(host, "host").strip();
        String rawUsername = Objects.requireNonNull(username, "username");
        if (!rawUsername.equals(rawUsername.strip())) throw new IllegalArgumentException("Invalid SSH username.");
        validate("ssh", rawHost, port, rawUsername);
        var entries = entries();
        for (JsonNode entry : entries) {
            if (sameIdentity(entry, rawHost, port, rawUsername)) return;
        }

        String base = discoveryAlias(rawHost, port, rawUsername);
        String alias = base;
        int attempt = 0;
        while (aliasExists(entries, alias)) {
            alias = discoveryAliasSuffix(rawHost, port, rawUsername, base, ++attempt);
        }
        var input = mapper.createObjectNode().put("alias", alias).put("host", rawHost).put("port", port)
                .put("username", rawUsername);
        addVerified(input, key);
    }

    @Override
    public synchronized void authenticated(Target target, com.sshtools.client.SshClient client) throws Exception {
        if (inventory != null) inventory.authenticated(target.host(), target.port(), client);
    }

    public static boolean usedSshTeams(com.sshtools.client.SshClient client) {
        return client != null && client.getConnection() != null
                && SSH_TEAMS_CONNECTIONS.get(client.getConnection()) == SSH_TEAMS_AUTHENTICATED;
    }

    static void markSshTeams(com.sshtools.client.SshClient client) {
        if (client.isAuthenticated() && client.getConnection() != null) {
            SSH_TEAMS_CONNECTIONS.put(client.getConnection(), SSH_TEAMS_AUTHENTICATED);
        }
    }

    private Target resolve(ArrayNode accounts, SshDestinationPolicy selected, String alias, Integer port,
            String username, java.util.Set<String> grants) throws ToolPermissionDenied {
        if (selected == SshDestinationPolicy.OPEN) {
            int endpointPort = port == null ? 22 : port;
            // A saved literal account takes precedence over a conflicting alias.
            // Resolve before checking grants so every caller gets the same destination.
            JsonNode named = null;
            for (JsonNode entry : accounts) {
                if (sameIdentity(entry, alias, endpointPort, username)) {
                    return openTarget(alias, endpointPort, entry, grants);
                }
                if (entry.path("alias").asText().equalsIgnoreCase(alias)
                        && entry.path("username").asText().equals(username)) named = entry;
            }
            if (named != null) {
                String host = named.path("host").asText();
                int configuredPort = named.path("port").asInt();
                if (port == null || port == configuredPort) {
                    return openTarget(host, configuredPort, named, grants);
                }
                // Auto-discovery can use the hostname itself as the alias.
                if (!normalizedHost(host).equals(normalizedHost(alias)))
                    throw new ToolPermissionDenied("Port does not match the saved SSH alias.");
            }
            return target(alias, endpointPort, null);
        }
        for (JsonNode entry : accounts) {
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
                return target(host, configuredPort, entry);
            } catch (Exception exception) {
                throw new ToolPermissionDenied("Could not unlock the node's SSH credentials");
            }
        }
        throw new ToolPermissionDenied("SSH server alias, port or username is not allowed");
    }

    public record AccountKeys(String id, ArrayNode keys) {}

    public synchronized AccountKeys accountKeys(String host, int port, String user) {
        for (var row : entries()) {
            if (sameIdentity(row, host, port, user)) return keys(row);
        }
        return null;
    }

    private AccountKeys keys(JsonNode row) {
        if (row.has("trustedHostKeys") && !row.get("trustedHostKeys").isArray())
            throw new IllegalStateException("Invalid account trust data.");
        return new AccountKeys(grantId(row), row.has("trustedHostKeys")
                ? (ArrayNode) row.get("trustedHostKeys") : mapper.createArrayNode());
    }

    public synchronized void changeKeys(String host, int port, String user, AccountKeys expected,
            ArrayNode replacement) throws java.io.IOException {
        var entries = entries();
        for (var row : entries) {
            if (sameIdentity(row, host, port, user) && keys(row).equals(expected)) {
                ((ObjectNode) row).set("trustedHostKeys", replacement);
                save(entries);
                return;
            }
        }
        throw new IllegalArgumentException("SSH account changed. Reload before continuing.");
    }

    private static String grantId(JsonNode entry) {
        if (entry.hasNonNull("id")) {
            return entry.path("id").asText();
        }
        String legacy = entry.path("alias").asText() + "\0" + entry.path("host").asText()
                + "\0" + entry.path("port").asInt() + "\0" + entry.path("username").asText();
        return java.util.UUID.nameUUIDFromBytes(legacy.getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
    }

    private static void validate(String alias, String host, int port, String username) {
        if (!alias.matches("[a-z0-9][a-z0-9._-]{0,62}")
                || !host.matches("[a-zA-Z0-9:][a-zA-Z0-9.:%_-]{0,252}")
                || username.isEmpty() || username.length() > 128
                || username.codePoints().anyMatch(Character::isISOControl)
                || port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid alias, hostname, port or username.");
        }
    }

    public static String normalizedHost(String host) {
        String normalized = Objects.requireNonNull(host, "host").toLowerCase(Locale.ROOT);
        while (normalized.endsWith(".")) normalized = normalized.substring(0, normalized.length() - 1);
        if ("localhost".equals(normalized)) return "127.0.0.1";
        if (normalized.matches("(?:0{1,4}:){7}0*1")) return "::1";
        return normalized;
    }

    private Target openTarget(String host, int port, JsonNode entry, java.util.Set<String> grants)
            throws ToolPermissionDenied {
        boolean granted = grants == null || grants.contains(grantId(entry));
        return target(host, port, granted ? entry : null);
    }

    private Target target(String host, int port, JsonNode entry) throws ToolPermissionDenied {
        if (entry == null) return new Target(host, port, null, null, null);
        try {
            JsonNode credentials = credentials(entry);
            return new Target(host, port, credentials.path("password").asText(null),
                    credentials.path("privateKey").asText(null), credentials.path("passphrase").asText(null));
        } catch (Exception exception) {
            throw new ToolPermissionDenied("Could not unlock the node's SSH credentials");
        }
    }

    private static boolean sameIdentity(JsonNode entry, String host, int port, String username) {
        return port == entry.path("port").asInt()
                && username.equals(entry.path("username").asText())
                && normalizedHost(host).equals(normalizedHost(entry.path("host").asText()));
    }

    private static String discoveryAlias(String host, int port, String username) {
        String normalized = normalizedHost(host);
        if (normalized.matches("[a-z0-9][a-z0-9._-]{0,62}")) return normalized;
        return "ssh-" + identityHash(host, port, username, 16);
    }

    private static String discoveryAliasSuffix(String host, int port, String username, String base, int attempt) {
        String suffix = "-" + identityHash(host, port, username, 12) + "-" + attempt;
        int available = 63 - suffix.length();
        return (base.length() > available ? base.substring(0, available) : base) + suffix;
    }

    private static boolean aliasExists(ArrayNode entries, String alias) {
        for (JsonNode entry : entries) {
            if (alias.equals(entry.path("alias").asText())) return true;
        }
        return false;
    }

    private static String identityHash(String host, int port, String username, int length) {
        String identity = normalizedHost(host) + "\0" + port + "\0" + username;
        return java.util.UUID.nameUUIDFromBytes(identity.getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .toString().replace("-", "").substring(0, length);
    }

    private JsonNode credentials(JsonNode entry) throws Exception {
        return entry.hasNonNull("credentials")
                ? mapper.readTree(encryption().decrypt(entry.path("credentials").asText()))
                : mapper.createObjectNode();
    }

    private static boolean hasCredential(JsonNode credentials, String field) {
        return credentials.hasNonNull(field) && !credentials.path(field).asText().isBlank();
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
