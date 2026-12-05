package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Objects;

final class FileLocalAccessStore implements LocalAccessStore {
    private final Path directory;

    FileLocalAccessStore(Path directory) throws IOException {
        this.directory = directory.toAbsolutePath().normalize();
        AccessStateFiles.createPrivateDirectory(this.directory);
    }

    private Path path(Section section) {
        return directory.resolve(section == Section.SSH_SERVERS ? "ssh-accounts.json" : "direct-tokens.json");
    }

    @Override
    public String read(Section section) {
        try {
            return readPrivate(path(section));
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    @Override
    public void write(Section section, String expected, String value) throws IOException {
        locked(directory, () -> {
            if (!Objects.equals(readPrivate(path(section)), expected)) {
                throw new IOException("Access configuration changed. Retry the operation.");
            }
            writePrivate(path(section), value);
            return null;
        });
    }

    @Override
    public SoftwareEncryptionProvider newSshEncryptionProvider() throws IOException {
        return locked(directory, () -> {
            Path keyStore = directory.resolve("ssh-credentials.p12");
            if (Files.exists(keyStore, LinkOption.NOFOLLOW_LINKS)) requirePrivateFile(keyStore);
            Path passwordPath = directory.resolve("ssh-credentials-key");
            String password = readPrivate(passwordPath);
            if (password == null) {
                password = LocalAccessStore.randomToken();
                writePrivate(passwordPath, password);
            }
            var provider = SoftwareEncryptionProvider.builder().setKeystore(keyStore)
                    .setKeystoreAlias("ssh-credentials").setKeystorePassword(password).build();
            protectKeystore(keyStore);
            return provider;
        });
    }

    static void protectKeystore(Path keyStore) throws IOException {
        if (Files.getFileStore(keyStore).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(keyStore, PosixFilePermissions.fromString("rw-------"));
        } else {
            AccessStateFiles.restrictAclToOwner(keyStore, false);
        }
        requirePrivateFile(keyStore);
    }

    private static String readPrivate(Path path) throws IOException {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return null;
        requirePrivateFile(path);
        return Files.readString(path);
    }

    private static void requirePrivateFile(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Invalid access state file " + path);
        }
        AccessStateFiles.verifyOwnerOnly(path);
    }

    private static void writePrivate(Path path, String value) throws IOException {
        Path temp = AccessStateFiles.createOwnerOnlyTempFile(path.getParent(), ".access-", ".tmp");
        try {
            Files.writeString(temp, value);
            try (var channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    static synchronized <T> T locked(Path directory, IoOperation<T> operation) throws IOException {
        Path lockPath = directory.resolve(".lock");
        try (var channel = FileChannel.open(lockPath, StandardOpenOption.WRITE,
                StandardOpenOption.CREATE, LinkOption.NOFOLLOW_LINKS);
                var lock = channel.lock()) {
            return operation.run();
        }
    }

    @FunctionalInterface
    interface IoOperation<T> {
        T run() throws IOException;
    }
}
