package com.jadaptive.mcp;

import com.sshtools.common.knownhosts.KnownHostsKeyVerification;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.common.ssh.SshException;
import com.sshtools.common.ssh.components.SshPublicKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

final class InteractiveHostKeys {
    private final Path path;
    private final String destination;
    private final SshAuthenticationBroker.Interaction interaction;

    InteractiveHostKeys(Path path, String host, int port, SshAuthenticationBroker.Interaction interaction) {
        this.path = path.toAbsolutePath().normalize();
        this.destination = port == 22 ? host : "[" + host + "]:" + port;
        this.interaction = interaction;
    }

    boolean verify(SshPublicKey key) throws SshException {
        try {
            String snapshot = read();
            var verification = new Verification(snapshot);
            if (!verification.matches(destination, key)) {
                if (interaction == null || verification.blocked || key.getAlgorithm().contains("-cert-")
                        || !destination.matches("[a-zA-Z0-9_.:%\\[\\]-]+")) return false;
                var replacement = replacement(snapshot, key);
                boolean changed = verification.changed || !replacement.previous().isEmpty();
                String fingerprint = SshAuditMetadata.fingerprint(key);
                if (!interaction.approveHostKey(changed, key.getAlgorithm(), fingerprint, replacement.previous())) return false;
                persist(snapshot, replacement.contents());
            }
            if (interaction != null) interaction.verifiedHost(key.getFingerprint());
            return true;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception exception) {
            throw new SshException("SSH host key could not be verified and saved", SshException.POSSIBLE_CORRUPT_FILE);
        }
    }

    private String read() throws IOException {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return "";
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
            throw new IOException("Invalid known_hosts path");
        }
        return Files.readString(path);
    }

    private Replacement replacement(String snapshot, SshPublicKey key) throws Exception {
        var contents = new ArrayList<String>();
        var previous = new ArrayList<String>();
        for (String line : snapshot.lines().toList()) {
            String[] parts = line.strip().split("\\s+", 2);
            if (parts.length < 2 || parts[0].startsWith("#") || parts[0].startsWith("@")) {
                contents.add(line);
                continue;
            }
            var single = new Verification(line);
            boolean matched = false;
            for (var entry : single.getKeyEntries()) {
                if (single.isKnownHost(destination, entry.getKey())) {
                    matched = true;
                    previous.add(entry.getKey().getFingerprint());
                }
            }
            if (!matched) {
                contents.add(line);
            } else if (!parts[0].startsWith("|")) {
                var names = List.of(parts[0].split(","));
                var remaining = names.stream().filter(name -> !name.equalsIgnoreCase(destination)).toList();
                if (!remaining.isEmpty()) {
                    boolean pattern = remaining.stream().anyMatch(name -> name.contains("*") || name.contains("?"));
                    String preserve = (pattern ? "!" + destination + "," : "") + String.join(",", remaining);
                    var check = new Verification(preserve + " " + parts[1]);
                    for (var entry : check.getKeyEntries()) {
                        if (check.isKnownHost(destination, entry.getKey())) {
                            throw new IOException("Cannot safely replace the matching known_hosts entry");
                        }
                    }
                    contents.add(preserve + " " + parts[1]);
                }
            }
        }
        contents.add(destination + " " + SshKeyUtils.getOpenSSHFormattedKey(key));
        return new Replacement(String.join("\n", contents) + "\n", previous.stream().distinct().limit(4).toList());
    }

    private void persist(String expected, String replacement) throws IOException {
        Path directory = path.getParent();
        if (!Files.exists(directory)) AccessStateFiles.createPrivateDirectory(directory);
        write(directory, expected, replacement);
    }

    private static final Object WRITE_LOCK = new Object();

    private void write(Path directory, String expected, String replacement) throws IOException {
        synchronized (WRITE_LOCK) {
            Path lock = directory.resolve(path.getFileName() + ".maverick.lock");
            try (var channel = java.nio.channels.FileChannel.open(lock, StandardOpenOption.WRITE,
                    StandardOpenOption.CREATE, LinkOption.NOFOLLOW_LINKS); var ignored = channel.lock()) {
                if (Files.isSymbolicLink(path) || !read().equals(expected)) {
                    throw new IOException("known_hosts changed during verification or is a symbolic link");
                }
                boolean posix = Files.getFileStore(directory)
                        .supportsFileAttributeView(java.nio.file.attribute.PosixFileAttributeView.class);
                Path temporary = posix
                        ? AccessStateFiles.createOwnerOnlyTempFile(directory, ".known-hosts-", ".tmp")
                        : Files.createTempFile(directory, ".known-hosts-", ".tmp");
                try {
                    if (!posix) {
                        // A normal Windows .ssh directory can inherit system and administrator ACLs.
                        AccessStateFiles.restrictAclToOwner(temporary, false);
                        AccessStateFiles.verifyOwnerOnly(temporary);
                    }
                    Files.writeString(temporary, replacement);
                    Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } finally {
                    Files.deleteIfExists(temporary);
                }
            }
        }
    }

    private record Replacement(String contents, List<String> previous) {}

    private static final class Verification extends KnownHostsKeyVerification {
        private boolean changed;
        private boolean blocked;

        Verification(String contents) throws SshException, IOException {
            super(contents);
            setUseReverseDNS(false);
            setUseCanonicalHostnames(false);
        }

        boolean matches(String host, SshPublicKey key) throws SshException {
            try {
                return verifyHost(host, key);
            } catch (Mismatch exception) {
                changed = true;
                return false;
            }
        }

        @Override
        protected void onHostKeyMismatch(String host, List<SshPublicKey> allowed, SshPublicKey actual)
                throws SshException {
            throw new Mismatch();
        }

        @Override
        protected void onRevokedKey(String host, SshPublicKey key) {
            blocked = true;
        }
    }
    private static final class Mismatch extends SshException {
        Mismatch() {
            super("Host key does not match known_hosts", SshException.POSSIBLE_CORRUPT_FILE);
        }
    }
}
