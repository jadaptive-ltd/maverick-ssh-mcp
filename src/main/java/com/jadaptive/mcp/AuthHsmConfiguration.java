package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.HardwareEncryptionProvider;
import com.jadaptive.hsm.encrypt.HsmEncryptionProvider;
import com.jadaptive.hsm.encrypt.PlatformEncryptionProvider;
import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Map;

final class AuthHsmConfiguration {
    private static final String PREFIX = "MAVERICK_AUTH_HSM_";

    private AuthHsmConfiguration() {}

    static AuthCredentialVault open(Map<String, String> configuration) throws IOException {
        return open(configuration, McpStorage.persistentDirectory());
    }

    static ManagedSecrets openManagedSecrets(Map<String, String> configuration) throws IOException {
        return openManagedSecrets(configuration, McpStorage.persistentDirectory());
    }

    static ManagedSecrets openManagedSecrets(Map<String, String> configuration, Path persistentDirectory)
            throws IOException {
        if (configuration.containsKey("MAVERICK_AUTH_VAULT_KEY_FILE")) {
            throw new IOException("Replace the legacy authentication vault setting with MAVERICK_AUTH_HSM_PROVIDER");
        }
        String provider = configuration.getOrDefault(PREFIX + "PROVIDER", "auto").strip();
        if (provider.equals("disabled")) return null;
        Path state = persistentDirectory.resolve("managed-secrets");
        if (provider.equals("auto")) {
            try {
                var backend = PlatformEncryptionProvider.currentPlatform().orElse(null);
                return backend == null ? null : managedPlatform(state, backend);
            } catch (IOException | RuntimeException | LinkageError failure) {
                return null;
            }
        }
        var platformBackend = switch (provider) {
            case "keychain" -> PlatformEncryptionProvider.Backend.MAC_KEYCHAIN;
            case "dpapi" -> PlatformEncryptionProvider.Backend.WINDOWS_DPAPI;
            case "secret-service" -> PlatformEncryptionProvider.Backend.LINUX_SECRET_SERVICE;
            default -> null;
        };
        if (platformBackend != null) return managedPlatform(state, platformBackend);
        if (Files.exists(state.resolve(".platform-provider"), LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("This managed secret vault uses a platform provider. Reopen it with the original provider.");
        }
        HsmEncryptionProvider encryption;
        try {
            encryption = provider.equals("software") ? software(configuration, persistentDirectory) : hardware(provider, configuration);
        } catch (RuntimeException | LinkageError exception) {
            throw new IOException("The configured secret HSM provider could not be initialized");
        }
        return new ManagedSecrets(state, encryption);
    }

    static AuthCredentialVault open(Map<String, String> configuration, Path persistentDirectory) throws IOException {
        if (configuration.containsKey("MAVERICK_AUTH_VAULT_KEY_FILE")) {
            throw new IOException("Replace the legacy authentication vault setting with MAVERICK_AUTH_HSM_PROVIDER");
        }
        String provider = configuration.getOrDefault(PREFIX + "PROVIDER", "auto").strip();
        if (provider.equals("disabled")) return null;
        Path state = persistentDirectory.resolve("auth-hsm-vault");
        if (provider.equals("auto")) {
            try {
                var backend = PlatformEncryptionProvider.currentPlatform().orElse(null);
                return backend == null ? null : platform(state, backend);
            } catch (IOException | RuntimeException | LinkageError failure) {
                System.getLogger(AuthHsmConfiguration.class.getName()).log(System.Logger.Level.INFO,
                        "Secure credential saving is unavailable. Configure an HSM provider to enable it.");
                return null;
            }
        }
        var platformBackend = switch (provider) {
            case "keychain" -> PlatformEncryptionProvider.Backend.MAC_KEYCHAIN;
            case "dpapi" -> PlatformEncryptionProvider.Backend.WINDOWS_DPAPI;
            case "secret-service" -> PlatformEncryptionProvider.Backend.LINUX_SECRET_SERVICE;
            default -> null;
        };
        if (platformBackend != null) return platform(state, platformBackend);
        if (Files.exists(state.resolve(".platform-provider"), LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("This vault uses a platform provider. Reopen it with the original provider.");
        }
        HsmEncryptionProvider encryption;
        try {
            encryption = provider.equals("software") ? software(configuration, persistentDirectory) : hardware(provider, configuration);
        } catch (RuntimeException | LinkageError exception) {
            throw new IOException("The configured credential HSM provider could not be initialized");
        }
        return new AuthCredentialVault(state, encryption);
    }

    private static AuthCredentialVault platform(Path state, PlatformEncryptionProvider.Backend backend)
            throws IOException {
        AccessStateFiles.createPrivateDirectory(state);
        return FileLocalAccessStore.locked(state, () -> {
            Path marker = state.resolve(".platform-provider");
            boolean bound = Files.exists(marker, LinkOption.NOFOLLOW_LINKS);
            String namespace = "maverick-ssh-mcp." + hashPath(state);
            String fingerprint = backend.name() + "\n" + namespace + "\n";
            String probe = "maverick-platform-vault:" + namespace;
            if (bound) {
                if (!Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS) || Files.size(marker) > 16384) {
                    throw new IOException("Invalid credential vault provider record");
                }
                AccessStateFiles.verifyOwnerOnly(marker);
                String binding = Files.readString(marker);
                if (!binding.startsWith(fingerprint)) throw new IOException("Credential vault provider changed");
                var encryption = PlatformEncryptionProvider.open(backend, namespace, false);
                if (!probe.equals(platformProbe(encryption, binding.substring(fingerprint.length()), false))) {
                    throw new IOException("Credential vault key changed");
                }
                return new AuthCredentialVault(state, encryption);
            }
            try (var entries = Files.list(state)) {
                if (entries.anyMatch(path -> path.getFileName().toString().matches("[a-f0-9]{64}"))) {
                    throw new IOException("The existing credential vault requires its original HSM provider");
                }
            }
            var encryption = PlatformEncryptionProvider.open(backend, namespace, true);
            var vault = new AuthCredentialVault(state, encryption);
            String binding = fingerprint + platformProbe(encryption, probe, true);
            Path temp = AccessStateFiles.createOwnerOnlyTempFile(state, ".platform-provider-", ".tmp");
            try {
                Files.writeString(temp, binding);
                Files.move(temp, marker, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temp);
            }
            return vault;
        });
    }

    private static ManagedSecrets managedPlatform(Path state, PlatformEncryptionProvider.Backend backend)
            throws IOException {
        AccessStateFiles.createPrivateDirectory(state);
        return FileLocalAccessStore.locked(state, () -> {
            Path marker = state.resolve(".platform-provider");
            boolean bound = Files.exists(marker, LinkOption.NOFOLLOW_LINKS);
            String namespace = "maverick-ssh-mcp.managed-secrets." + hashPath(state);
            String fingerprint = backend.name() + "\n" + namespace + "\n";
            String probe = "maverick-managed-secrets:" + namespace;
            if (bound) {
                if (!Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS) || Files.size(marker) > 16384)
                    throw new IOException("Invalid managed secret provider record");
                AccessStateFiles.verifyOwnerOnly(marker);
                String binding = Files.readString(marker);
                if (!binding.startsWith(fingerprint)) throw new IOException("Managed secret provider changed");
                var encryption = PlatformEncryptionProvider.open(backend, namespace, false);
                if (!probe.equals(platformProbe(encryption, binding.substring(fingerprint.length()), false)))
                    throw new IOException("Managed secret key changed");
                return new ManagedSecrets(state, encryption);
            }
            try (var entries = Files.list(state)) {
                if (entries.anyMatch(path -> path.getFileName().toString().matches("[a-f0-9]{64}")))
                    throw new IOException("The existing managed secret vault requires its original HSM provider");
            }
            var encryption = PlatformEncryptionProvider.open(backend, namespace, true);
            var vault = new ManagedSecrets(state, encryption);
            String binding = fingerprint + platformProbe(encryption, probe, true);
            Path temp = AccessStateFiles.createOwnerOnlyTempFile(state, ".platform-provider-", ".tmp");
            try {
                Files.writeString(temp, binding);
                Files.move(temp, marker, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temp);
            }
            return vault;
        });
    }

    private static String hashPath(Path state) throws IOException {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(state.toRealPath().toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException failure) {
            throw new IOException("SHA-256 unavailable", failure);
        }
    }

    private static String platformProbe(HsmEncryptionProvider encryption, String value, boolean encrypt) throws IOException {
        try {
            return encrypt ? encryption.encrypt(value) : encryption.decrypt(value);
        } catch (Exception | LinkageError failure) {
            throw new IOException("Credential vault key unavailable", failure);
        }
    }

    static SoftwareEncryptionProvider software(Map<String, String> configuration) throws IOException {
        return software(configuration, McpStorage.persistentDirectory());
    }

    private static SoftwareEncryptionProvider software(Map<String, String> configuration, Path persistentDirectory)
            throws IOException {
        Path explicit = McpStorage.configuredPath(configuration, PREFIX + "KEYSTORE");
        Path keystore = (explicit == null ? persistentDirectory.resolve("hsm/ssh-credentials.p12") : explicit)
                .toAbsolutePath();
        AccessStateFiles.createPrivateDirectory(keystore.getParent());
        return FileLocalAccessStore.locked(keystore.getParent(), () -> {
            if (Files.exists(keystore, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(keystore, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid HSM keystore path");
                AccessStateFiles.verifyOwnerOnly(keystore);
            }
            var provider = SoftwareEncryptionProvider.builder().setKeystore(keystore)
                    .setKeystorePassword(required(configuration, "KEYSTORE_PASSWORD"))
                    .setKeystoreAlias(configuration.getOrDefault(PREFIX + "KEY_LABEL", "maverick-ssh-mcp")).build();
            FileLocalAccessStore.protectKeystore(keystore);
            return provider;
        });
    }

    private static HardwareEncryptionProvider hardware(String provider, Map<String, String> configuration)
            throws IOException {
        var builder = new HardwareEncryptionProvider.Builder()
                .setCreateIfMissing(false)
                .setKeyLabel(configuration.getOrDefault(PREFIX + "KEY_LABEL", "maverick-ssh-mcp"));
        switch (provider) {
            case "pkcs11" -> builder.setPkcs11Config(required(configuration, "PKCS11_CONFIG"));
            case "linux", "windows", "mac", "secure-enclave" -> builder.setNativeBackend(provider);
            case "gcp-kms" -> builder.setGoogleCloudKmsKeyName(required(configuration, "GCP_KEY_NAME"))
                    .setGoogleCloudCredentialsPath(configuration.get(PREFIX + "GCP_CREDENTIALS_PATH"));
            case "jca" -> builder.setJcaProvider(required(configuration, "JCA_PROVIDER"))
                    .setKeystoreType(required(configuration, "KEYSTORE_TYPE"))
                    .setKeystorePath(configuration.get(PREFIX + "KEYSTORE"))
                    .setKeystorePassword(configuration.get(PREFIX + "KEYSTORE_PASSWORD"));
            default -> throw new IOException("Unknown credential HSM provider");
        }
        return builder.build();
    }

    private static String required(Map<String, String> configuration, String name) throws IOException {
        String setting = PREFIX + name;
        String value = configuration.get(setting);
        if (value == null || value.isBlank()) throw new IOException("Missing configuration for " + setting);
        return value;
    }
}
