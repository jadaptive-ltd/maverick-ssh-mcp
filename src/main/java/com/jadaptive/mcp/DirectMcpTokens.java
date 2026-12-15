package com.jadaptive.mcp;

import com.jadaptive.mcp.McpRuntime.DirectBearerAccess;
import com.jadaptive.mcp.SshConnectionGate;
import com.jadaptive.mcp.ToolPermissionDenied;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

public final class DirectMcpTokens {
    private static final String PREFIX = "jcb_local_";
    private final ObjectMapper mapper = new ObjectMapper();
    private final LocalAccessStore store;
    private String original;
    private final SshServerAccess sshServers;

    public DirectMcpTokens(LocalAccessStore store, SshServerAccess sshServers) {
        this.store = store;
        this.sshServers = sshServers;
    }

    public synchronized List<Map<String, Object>> list() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (JsonNode entry : entries()) {
            result.add(Map.of("id", entry.path("id").asText(), "name", entry.path("name").asText(),
                    "expiresAt", entry.path("expiresAt").asText(),
                    "lastUsed", entry.path("lastUsed").asText(""), "grants", grants(entry)));
        }
        return result;
    }

    public synchronized String create(JsonNode input) throws IOException {
        String name = input.path("name").asText().strip();
        int days = input.path("days").asInt(0);
        if (name.isBlank() || name.length() > 100 || days < 1 || days > 365) {
            throw new IllegalArgumentException("Enter a name and an expiry between 1 and 365 days.");
        }
        Set<String> existing = new HashSet<>();
        sshServers.list().forEach(server -> existing.add((String) server.get("id")));
        Set<String> requested = grants(input);
        if (!existing.containsAll(requested)) {
            throw new IllegalArgumentException("An SSH account is no longer available. Refresh the list.");
        }
        var entries = entries();
        if (entries.size() >= 100) {
            throw new IllegalArgumentException("Remove an old token before creating another.");
        }
        var entry = entries.addObject().put("name", name)
                .put("expiresAt", Instant.now().plus(days, ChronoUnit.DAYS).toString());
        var selected = entry.putArray("grants");
        requested.forEach(selected::add);
        String token = issue(entry);
        save(entries);
        return token;
    }

    public synchronized String rotate(String id) throws IOException {
        var entries = entries();
        for (JsonNode entry : entries) {
            if (id.equals(entry.path("id").asText())) {
                if (!expiresAt(entry).isAfter(Instant.now())) {
                    throw new IllegalArgumentException("This token has expired. Create a new token.");
                }
                String token = issue((ObjectNode) entry);
                save(entries);
                return token;
            }
        }
        throw new IllegalArgumentException("Token not found.");
    }

    public synchronized void revoke(String id) throws IOException {
        var entries = entries();
        for (int index = 0; index < entries.size(); index++) {
            if (id.equals(entries.get(index).path("id").asText())) {
                entries.remove(index);
                save(entries);
                return;
            }
        }
    }

    public synchronized DirectBearerAccess authenticate(String token) {
        if (!token.startsWith(PREFIX) || token.length() != PREFIX.length() + 43) return null;
        String hash = digest(token);
        var entries = entries();
        Instant now = Instant.now();
        for (JsonNode entry : entries) {
            if (!MessageDigest.isEqual(hash.getBytes(StandardCharsets.US_ASCII),
                    entry.path("hash").asText().getBytes(StandardCharsets.US_ASCII))) continue;
            Instant expiry = expiresAt(entry);
            if (!expiry.isAfter(now)) return null;
            updateLastUsed(entries, (ObjectNode) entry, now);
            String id = entry.path("id").asText();
            Set<String> permitted = Set.copyOf(grants(entry));
            return new DirectBearerAccess(id, expiry, new SshConnectionGate() {
                @Override
                public Target authorize(String alias, Integer port, String username) throws ToolPermissionDenied {
                    if (!active(id)) throw new ToolPermissionDenied("Direct MCP token is inactive");
                    return sshServers.authorize(alias, port, username, permitted);
                }

                @Override
                public void authenticated(Target target, com.sshtools.client.SshClient client) throws Exception {
                    if (!active(id)) throw new ToolPermissionDenied("Direct MCP token is inactive");
                    sshServers.authenticated(target, client);
                }

                @Override
                public boolean allowsUnmanagedIo() {
                    return false;
                }
            });
        }
        return null;
    }

    public synchronized boolean active(String id) {
        for (JsonNode entry : entries()) {
            if (id.equals(entry.path("id").asText())) return expiresAt(entry).isAfter(Instant.now());
        }
        return false;
    }

    private void updateLastUsed(ArrayNode entries, ObjectNode entry, Instant now) {
        String lastUsed = entry.path("lastUsed").asText("");
        if (!lastUsed.isEmpty() && Instant.parse(lastUsed).plusSeconds(300).isAfter(now)) return;
        entry.put("lastUsed", now.toString());
        try {
            save(entries);
        } catch (IOException exception) {
            System.getLogger(DirectMcpTokens.class.getName()).log(System.Logger.Level.WARNING,
                    "Could not record direct MCP token usage");
        }
    }

    private static Set<String> grants(JsonNode entry) {
        Set<String> result = new java.util.LinkedHashSet<>();
        for (JsonNode grant : entry.path("grants")) {
            result.add(grant.asText());
        }
        return result;
    }

    private static String issue(ObjectNode entry) {
        String secret = PREFIX + LocalAccessStore.randomToken();
        entry.put("id", UUID.randomUUID().toString());
        entry.put("hash", digest(secret));
        entry.remove("lastUsed");
        return secret;
    }

    private static Instant expiresAt(JsonNode entry) {
        return Instant.parse(entry.path("expiresAt").asText());
    }

    private static String digest(String secret) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private ArrayNode entries() {
        String data = original = store.read(LocalAccessStore.Section.TOKENS);
        if (data == null) return mapper.createArrayNode();
        if (mapper.readTree(data) instanceof ArrayNode entries) return entries;
        throw new IllegalStateException("Invalid direct MCP token state");
    }

    private void save(ArrayNode entries) throws IOException {
        String data = mapper.writeValueAsString(entries);
        store.write(LocalAccessStore.Section.TOKENS, original, data);
    }
}
