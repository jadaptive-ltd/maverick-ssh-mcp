package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.common.publickey.SshKeyPairGenerator;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.common.publickey.SshPrivateKeyFileFactory;
import com.sshtools.common.ssh.components.SshPublicKey;
import com.sshtools.server.InMemoryPublicKeyAuthenticator;
import com.sshtools.server.SshServer;

class SshAuditKeyTest {
    @TempDir
    Path directory;

    private record Negotiated(String kex, String hostKey, String clientServerCipher,
            String clientServerMac, String clientServerCompression, String serverClientCipher,
            String serverClientMac, String serverClientCompression) {}

    private record Authentication(String method, boolean accepted, String fingerprint) {}

    @Test
    @Timeout(20)
    void auditsConfiguredPublicKeyAcceptanceAndRejection() throws Exception {
        int port;
        try (var probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = probe.getLocalPort();
        }

        var serverKey = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var identity = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        Path sshDirectory = Files.createDirectory(directory.resolve(".ssh"));
        Path identityFile = sshDirectory.resolve("audit_identity");
        SshPrivateKeyFileFactory.createFile(identity, (String) null, identityFile.toFile());
        String rawIdentity = Files.readString(identityFile);

        Files.writeString(sshDirectory.resolve("config"), """
                Host *
                    IdentityFile ~/.ssh/audit_identity
                    IdentitiesOnly yes
                    PreferredAuthentications publickey
                """);
        Path knownHosts = sshDirectory.resolve("known_hosts");
        Files.writeString(knownHosts, "[127.0.0.1]:" + port + " "
                + SshKeyUtils.getOpenSSHFormattedKey(serverKey.getPublicKey())
                + System.lineSeparator());

        String originalHome = System.getProperty("user.home");
        String originalKnownHosts = System.getProperty("maverick.auth.known-hosts");
        System.setProperty("user.home", directory.toString());
        System.setProperty("maverick.auth.known-hosts", knownHosts.toString());
        try (var server = new SshServer("127.0.0.1", port)) {
            server.addHostKey(serverKey);
            server.addAuthenticator(new InMemoryPublicKeyAuthenticator()
                    .addAuthorizedKey("accepted", identity.getPublicKey()));
            server.start();

            var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
            var audits = new ArrayList<Audit>();
            audits.addAll(connect("accepted", port, teams, identity.getPublicKey(), true, rawIdentity));
            audits.addAll(connect("rejected", port, teams, identity.getPublicKey(), false, rawIdentity));

            assertEquals(2, audits.size());
            assertEquals(List.of(true, false), audits.stream().map(Audit::authentication)
                    .map(Authentication::accepted).toList());
        } finally {
            System.setProperty("user.home", originalHome);
            if (originalKnownHosts == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", originalKnownHosts);
        }
    }

    private List<Audit> connect(String username, int port, SshTeamsService teams,
            SshPublicKey identity, boolean expectedAccepted, String rawIdentity) throws Exception {
        var negotiated = new AtomicReference<Negotiated>();
        var authentications = new CopyOnWriteArrayList<Authentication>();
        var failures = new java.util.concurrent.atomic.AtomicInteger();
        var audit = new SshAuthenticationBroker.ConnectionAudit() {
            @Override
            public void connected(SshClient client) {
                var connection = client.getConnection();
                negotiated.set(new Negotiated(
                        connection.getKeyExchangeInUse(),
                        connection.getHostKeyInUse(),
                        connection.getCipherInUseCS(),
                        connection.getMacInUseCS(),
                        connection.getCompressionInUseCS(),
                        connection.getCipherInUseSC(),
                        connection.getMacInUseSC(),
                        connection.getCompressionInUseSC()));
            }

            @Override
            public void authentication(String method, boolean accepted, String publicKeyFingerprint) {
                authentications.add(new Authentication(method, accepted, publicKeyFingerprint));
            }

            @Override
            public void failed() {
                failures.incrementAndGet();
            }
        };

        SshClient client = MaverickSshAuthentication.connect(
                SshClientBuilder.create().withTarget("127.0.0.1", port).withUsername(username)
                        .withConnectTimeout(Duration.ofSeconds(5)),
                "127.0.0.1", port, null, teams, null, null, audit);
        try (client) {
            assertEquals(expectedAccepted, client.isAuthenticated());
            assertEquals(0, failures.get());
            assertEquals(1, authentications.size());
            var authentication = authentications.getFirst();
            assertEquals("publickey", authentication.method());
            assertEquals(expectedAccepted, authentication.accepted());
            assertEquals(fingerprint(identity), authentication.fingerprint());

            Negotiated values = negotiated.get();
            assertNotNull(values);
            assertNotBlank(values.kex());
            assertNotBlank(values.hostKey());
            assertNotBlank(values.clientServerCipher());
            assertNotBlank(values.clientServerMac());
            assertNotBlank(values.clientServerCompression());
            assertNotBlank(values.serverClientCipher());
            assertNotBlank(values.serverClientMac());
            assertNotBlank(values.serverClientCompression());

            String auditOutput = values + authentications.toString();
            assertFalse(auditOutput.contains(rawIdentity));
            assertFalse(auditOutput.contains("-----BEGIN"));
        }
        return List.of(new Audit(expectedAccepted, authentications.getFirst()));
    }

    private record Audit(boolean authenticated, Authentication authentication) {}

    private static String fingerprint(SshPublicKey key) throws Exception {
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
    }

    private static void assertNotBlank(String value) {
        assertNotNull(value);
        assertFalse(value.isBlank());
    }
}
