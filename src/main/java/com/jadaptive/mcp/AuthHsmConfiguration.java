package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.HardwareEncryptionProvider;
import com.jadaptive.hsm.encrypt.HsmEncryptionProvider;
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

    static AuthCredentialVault open(Map<String, String> configuration, Path persistentDirectory) throws IOException {
        if (configuration.containsKey("MAVERICK_AUTH_VAULT_KEY_FILE")) {
            throw new IOException("Replace the legacy authentication vault setting with MAVERICK_AUTH_HSM_PROVIDER");
        }
        String provider = configuration.getOrDefault(PREFIX + "PROVIDER", "disabled").strip();
        if (provider.equals("disabled")) return null;
        HsmEncryptionProvider encryption;
        try {
            encryption = provider.equals("software") ? software(configuration, persistentDirectory) : hardware(provider, configuration);
        } catch (RuntimeException | LinkageError exception) {
            throw new IOException("The configured credential HSM provider could not be initialized");
        }
        Path state = persistentDirectory.resolve("auth-hsm-vault");
        return new AuthCredentialVault(state, encryption);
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
