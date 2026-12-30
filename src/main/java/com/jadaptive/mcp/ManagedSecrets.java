package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.HsmEncryptionProvider;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

public final class ManagedSecrets {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_VALUE_BYTES = 65_536;
    private static final int MAX_ENTRY_BYTES = 131_072;
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    private static final Pattern POLICY = Pattern.compile("ASK|ALLOW|DENY");
    private static final Set<String> RESERVED_ENVIRONMENT = Set.of(
            "PATH", "PWD", "OLDPWD", "HOME", "SHELL", "IFS", "ENV", "BASH_ENV", "CDPATH",
            "SHELLOPTS", "PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS3", "PS4",
            "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH", "SSH_AUTH_SOCK", "SSH_AGENT_PID", "GIT_ASKPASS",
            "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "PYTHONPATH", "PYTHONHOME",
            "CLASSPATH", "JAVA_HOME", "MAVEN_OPTS", "argv", "path", "cdpath", "fpath",
            "status", "pipestatus", "signals", "options", "commands", "functions",
            "builtins", "aliases", "reswords", "jobstates", "jobtexts");
    private final Path directory;
    private final HsmEncryptionProvider encryption;

    public record Entry(String name, String description, String account, String policy, boolean enabled) {
        public Entry {
            name = validName(name);
            description = validDescription(description);
            account = normalizeAccount(account);
            if (policy == null || !POLICY.matcher(policy).matches())
                throw new IllegalArgumentException("Invalid managed secret policy");
        }
    }

    record Resolved(Entry entry, String value, String fingerprint) {
        @Override public String toString() { return "Resolved[protected]"; }
    }

    public ManagedSecrets(Path directory, HsmEncryptionProvider encryption) throws IOException {
        Path requestedDirectory = Objects.requireNonNull(directory, "directory");
        this.encryption = Objects.requireNonNull(encryption, "encryption");
        try {
            String probe = java.util.UUID.randomUUID().toString();
            if (!probe.equals(encryption.decrypt(encryption.encrypt(probe))))
                throw new IOException("Managed secret HSM provider returned invalid data");
        } catch (Exception | LinkageError exception) {
            throw new IOException("Managed secret HSM provider is unavailable");
        }
        AccessStateFiles.createPrivateDirectory(requestedDirectory);
        this.directory = requestedDirectory.toRealPath();
    }

    public List<Entry> list() throws IOException {
        return FileLocalAccessStore.locked(directory, () -> {
            var entries = new ArrayList<Entry>();
            try (var files = Files.list(directory)) {
                for (Path file : files.filter(ManagedSecrets::validEntryFile).sorted().toList()) {
                    var record = readRecord(file);
                    entries.add(entry(record));
                }
            }
            entries.sort(Comparator.comparing(Entry::account).thenComparing(Entry::name));
            return List.copyOf(entries);
        });
    }

    public void put(Entry entry, String value) throws IOException {
        put(entry, value, false);
    }

    public boolean putIfAbsent(Entry entry, String value) throws IOException {
        return put(entry, value, true);
    }

    public void remove(String account, String name) throws IOException {
        String normalized = normalizeAccount(account);
        String validName = validName(name);
        FileLocalAccessStore.locked(directory, () -> {
            Files.deleteIfExists(path(normalized, validName));
            return null;
        });
    }

    void removeIfUnchanged(Resolved selected) throws IOException {
        FileLocalAccessStore.locked(directory, () -> {
            var file = path(selected.entry().account(), selected.entry().name());
            var current = readRecord(file);
            if (current == null || !resolved(current).equals(selected)) throw new IOException("Secret changed");
            Files.delete(file);
            return null;
        });
    }

    Resolved resolve(String account, String name) throws IOException {
        String normalized = normalizeAccount(account);
        String validName = validName(name);
        return FileLocalAccessStore.locked(directory, () -> {
            JsonNode record = readRecord(path(normalized, validName));
            if (record == null && !normalized.isEmpty()) record = readRecord(path("", validName));
            if (record == null) return null;
            return resolved(record);
        });
    }

    boolean unchanged(String account, String name, Resolved expected) throws IOException {
        var current = resolve(account, name);
        return current != null && expected != null
                && current.entry().equals(expected.entry())
                && current.fingerprint().equals(expected.fingerprint());
    }

    static String normalizeAccount(String account) {
        if (account == null || account.isEmpty()) return "";
        if (account.length() > 320 || account.chars().anyMatch(Character::isISOControl))
            throw new IllegalArgumentException("Invalid managed secret account");
        int at = account.lastIndexOf('@');
        int colon = account.lastIndexOf(':');
        if (at <= 0 || colon <= at + 1 || colon == account.length() - 1
                || account.indexOf('@') != at) throw new IllegalArgumentException("Account must be username@host:port");
        String username = account.substring(0, at);
        String host = account.substring(at + 1, colon);
        int port;
        try {
            port = Integer.parseInt(account.substring(colon + 1));
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException("Invalid managed secret account port");
        }
        boolean bracketed = host.startsWith("[") && host.endsWith("]");
        if (host.startsWith("[") != host.endsWith("]")
                || bracketed && !host.substring(1, host.length() - 1).contains(":"))
            throw new IllegalArgumentException("Invalid managed secret account");
        if (bracketed) host = host.substring(1, host.length() - 1);
        if (port < 1 || port > 65535 || username.isBlank() || username.length() > 128
                || username.chars().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c)
                    || c == '@' || c == '[' || c == ']')
                || host.isBlank() || host.length() > 253 || !validHost(host))
            throw new IllegalArgumentException("Invalid managed secret account");
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        return username + "@" + (normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost)
                + ":" + port;
    }

    static String account(String username, String host, int port) {
        if (host == null || username == null) throw new IllegalArgumentException("Missing SSH identity");
        String formatted = host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host;
        return normalizeAccount(username + "@" + formatted + ":" + port);
    }

    private static boolean validHost(String host) {
        if (host.contains(":")) {
            if (!host.matches("[0-9A-Fa-f:.]+") || host.indexOf("::") != host.lastIndexOf("::")) return false;
            try {
                java.net.InetAddress address = java.net.InetAddress.getByName(host);
                return address instanceof java.net.Inet6Address;
            } catch (java.net.UnknownHostException failure) {
                return false;
            }
        }
        String value = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        if (value.isEmpty()) return false;
        for (String label : value.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")
                    || !label.matches("[A-Za-z0-9-]+")) return false;
        }
        return true;
    }

    static String validName(String name) {
        if (name == null || !NAME.matcher(name).matches())
            throw new IllegalArgumentException("Invalid managed secret name");
        return name;
    }

    static boolean safeEnvironmentName(String name) {
        if (name == null || !name.matches("[A-Za-z_][A-Za-z0-9_]{0,127}")) return false;
        return !RESERVED_ENVIRONMENT.contains(name) && !name.startsWith("SSH_")
                && !name.startsWith("MCP_") && !name.startsWith("MAVERICK_")
                && !name.startsWith("JAVA_") && !name.startsWith("LD_")
                && !name.startsWith("DYLD_") && !name.startsWith("BASH_");
    }

    private boolean put(Entry entry, String value, boolean createOnly) throws IOException {
        Entry validated = Objects.requireNonNull(entry, "entry");
        return FileLocalAccessStore.locked(directory, () -> writeLocked(validated, value, createOnly));
    }

    /** Change metadata without ever returning the credential to the caller. */
    public void update(Entry entry) throws IOException {
        FileLocalAccessStore.locked(directory, () -> {
            var current = readRecord(path(entry.account(), entry.name()));
            if (current == null) throw new IOException("Unknown managed secret");
            writeLocked(entry, current.path("value").asText(), false);
            return null;
        });
    }

    private boolean writeLocked(Entry validated, String value, boolean createOnly) throws IOException {
        validateValue(value);
        var node = JSON.createObjectNode()
                .put("name", validated.name())
                .put("description", validated.description())
                .put("account", validated.account())
                .put("policy", validated.policy())
                .put("enabled", validated.enabled())
                .put("value", value);
        String ciphertext;
        try {
            ciphertext = encryption.encrypt(JSON.writeValueAsString(node));
            if (ciphertext == null || ciphertext.isBlank()) throw new IOException();
        } catch (Exception | LinkageError failure) {
            throw new IOException("Managed secret HSM provider could not encrypt the entry");
        }
        byte[] encoded = ciphertext.getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_ENTRY_BYTES) throw new IOException("Managed secret entry is too large");
        {
            Path destination = path(validated.account(), validated.name());
            if (createOnly && Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) return false;
            Path temporary = AccessStateFiles.createOwnerOnlyTempFile(directory, ".managed-secret-", ".tmp");
            try {
                Files.write(temporary, encoded);
                try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                    channel.force(true);
                }
                Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                return true;
            } finally {
                Files.deleteIfExists(temporary);
            }
        }
    }

    private JsonNode readRecord(Path file) throws IOException {
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) return null;
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Invalid managed secret path");
        AccessStateFiles.verifyOwnerOnly(file);
        byte[] encoded;
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            encoded = input.readNBytes(MAX_ENTRY_BYTES + 1);
        }
        if (encoded.length == 0 || encoded.length > MAX_ENTRY_BYTES)
            throw new IOException("Invalid managed secret entry");
        try {
            JsonNode record = JSON.readTree(encryption.decrypt(new String(encoded, StandardCharsets.UTF_8)));
            for (String key : List.of("name", "description", "account", "policy", "value"))
                if (!record.path(key).isString()) throw new IOException("Invalid entry");
            if (!record.path("enabled").isBoolean()) throw new IOException("Invalid entry");
            Entry metadata = entry(record);
            if (!file.equals(path(metadata.account(), metadata.name()))) throw new IOException("Invalid scope");
            validateValue(record.path("value").asText(null));
            return record;
        } catch (Exception | LinkageError failure) {
            throw new IOException("Managed secret HSM provider could not decrypt the entry");
        }
    }

    private static Resolved resolved(JsonNode record) throws IOException {
        Entry entry = entry(record);
        String value = record.path("value").asText(null);
        try {
            String material = entry.toString() + "\n" + value;
            return new Resolved(entry, value, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(material.getBytes(StandardCharsets.UTF_8))));
        } catch (GeneralSecurityException failure) {
            throw new IOException("SHA-256 is unavailable", failure);
        }
    }

    private static Entry entry(JsonNode record) {
        if (!record.isObject()) throw new IllegalArgumentException("Invalid managed secret entry");
        return new Entry(record.path("name").asText(), record.path("description").asText(),
                record.path("account").asText(), record.path("policy").asText(),
                record.path("enabled").isBoolean() && record.path("enabled").asBoolean());
    }

    private Path path(String account, String name) throws IOException {
        try {
            String identity = account + "\n" + name;
            String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(identity.getBytes(StandardCharsets.UTF_8)));
            return directory.resolve(digest);
        } catch (GeneralSecurityException failure) {
            throw new IOException("SHA-256 is unavailable", failure);
        }
    }

    private static boolean validEntryFile(Path path) {
        return path.getFileName().toString().matches("[a-f0-9]{64}");
    }

    private static String validDescription(String value) {
        if (value == null) value = "";
        if (value.length() > 512 || value.codePoints().anyMatch(cp -> Character.isISOControl(cp)
                || Character.getType(cp) == Character.LINE_SEPARATOR
                || Character.getType(cp) == Character.PARAGRAPH_SEPARATOR))
            throw new IllegalArgumentException("Invalid managed secret description");
        return value;
    }

    private static void validateValue(String value) {
        if (value == null || value.isEmpty() || value.getBytes(StandardCharsets.UTF_8).length > MAX_VALUE_BYTES
                || value.indexOf('\0') >= 0)
            throw new IllegalArgumentException("Invalid managed secret value");
    }
}
