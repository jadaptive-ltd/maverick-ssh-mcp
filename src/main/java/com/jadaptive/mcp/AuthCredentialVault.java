package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.HsmEncryptionProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.HexFormat;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

final class AuthCredentialVault {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_ENTRY_BYTES = 65_536;
    private final Path directory;
    private final HsmEncryptionProvider encryption;

    AuthCredentialVault(Path directory, HsmEncryptionProvider encryption) throws IOException {
        this.encryption = java.util.Objects.requireNonNull(encryption);
        try {
            String probe = java.util.UUID.randomUUID().toString();
            if (!probe.equals(encryption.decrypt(encryption.encrypt(probe)))) {
                throw new IOException("Credential HSM provider returned invalid data");
            }
        } catch (Exception | LinkageError exception) {
            throw new IOException("Credential HSM provider is unavailable");
        }
        AccessStateFiles.createPrivateDirectory(directory);
        this.directory = directory.toRealPath();
    }

    String id(String context) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(context.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    synchronized void save(String id, JsonNode record) throws IOException {
        Path destination = path(id);
        var envelope = JSON.createObjectNode().put("id", id).set("record", record);
        String ciphertext;
        try {
            ciphertext = encryption.encrypt(JSON.writeValueAsString(envelope));
            if (ciphertext == null || ciphertext.isBlank()) throw new IOException();
        } catch (Exception | LinkageError exception) {
            throw new IOException("Credential HSM provider could not encrypt the entry");
        }
        byte[] encoded = ciphertext.getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_ENTRY_BYTES) throw new IOException("Credential entry is too large");
        Path temporary = AccessStateFiles.createOwnerOnlyTempFile(directory, ".credential-", ".tmp");
        try {
            Files.write(temporary, encoded);
            Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    synchronized JsonNode read(String id) throws IOException {
        Path file = path(id);
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return null;
        AccessStateFiles.verifyOwnerOnly(file);
        byte[] encoded;
        try (var input = Files.newInputStream(file)) {
            encoded = input.readNBytes(MAX_ENTRY_BYTES + 1);
        }
        if (encoded.length == 0 || encoded.length > MAX_ENTRY_BYTES) throw new IOException("Invalid credential entry");
        try {
            JsonNode envelope = JSON.readTree(encryption.decrypt(new String(encoded, StandardCharsets.UTF_8)));
            if (!id.equals(envelope.path("id").asText()) || !envelope.path("record").isObject()) {
                throw new IOException();
            }
            return envelope.path("record");
        } catch (Exception | LinkageError exception) {
            throw new IOException("Credential HSM provider could not decrypt the entry");
        }
    }

    synchronized java.util.List<String> ids() throws IOException {
        try (var files = Files.list(directory)) {
            return files.map(path -> path.getFileName().toString()).filter(AuthCredentialVault::validId).limit(256).toList();
        }
    }

    synchronized void remove(String id) throws IOException {
        Files.deleteIfExists(path(id));
    }

    private static boolean validId(String id) {
        return id.matches("[a-f0-9]{64}");
    }

    private Path path(String id) throws IOException {
        if (!validId(id)) throw new IOException("Invalid authentication vault entry");
        return directory.resolve(id);
    }

}
