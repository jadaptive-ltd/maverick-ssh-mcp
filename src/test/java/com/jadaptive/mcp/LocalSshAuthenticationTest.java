package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.common.publickey.SshKeyPairGenerator;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.server.InMemoryPasswordAuthenticator;
import com.sshtools.server.SshServer;

class LocalSshAuthenticationTest {
    private final HandleRegistry handles = new HandleRegistry();
    @org.junit.jupiter.api.AfterEach void closeHandles() { handles.close(); }
    @TempDir Path directory;

    private final java.util.Queue<String> reports = new java.util.concurrent.ConcurrentLinkedQueue<>();

    @org.junit.jupiter.api.extension.RegisterExtension
    final org.junit.jupiter.api.extension.TestWatcher failures = new org.junit.jupiter.api.extension.TestWatcher() {
        @Override
        public void testFailed(org.junit.jupiter.api.extension.ExtensionContext context, Throwable cause) {
            System.err.println("SSH worker diagnostics for " + context.getDisplayName());
            reports.forEach(System.err::print);
        }
    };

    // Record the worker failure before the broker converts it to a public status.
    private SshAuthenticationBroker.Attempt diagnose(String scenario, SshAuthenticationBroker.Attempt attempt) {
        return interaction -> {
            try {
                var client = attempt.connect(interaction);
                if (!client.isAuthenticated()) {
                    reports.add("SSH fixture " + scenario + " returned unauthenticated, connected="
                            + client.isConnected() + "\n");
                }
                return client;
            } catch (Exception failure) {
                reports.add(diagnostic(scenario, failure));
                throw failure;
            }
        };
    }

    private static String diagnostic(String scenario, Throwable failure) {
        var report = new StringBuilder("SSH fixture ").append(scenario)
                .append(" os=").append(System.getProperty("os.name"))
                .append(" arch=").append(System.getProperty("os.arch"))
                .append(" java=").append(Runtime.version())
                .append(" agentConfigured=").append(System.getenv("SSH_AUTH_SOCK") != null)
                .append(" customMethods=").append(System.getenv("MAVERICK_SSH_AUTH_METHODS") != null)
                .append('\n');
        // Exception messages can contain credentials, paths or server-supplied text.
        for (int depth = 0; failure != null && depth < 10; depth++, failure = failure.getCause()) {
            report.append(depth == 0 ? "Failure " : "Caused by ").append(failure.getClass().getName()).append('\n');
            for (var frame : failure.getStackTrace()) report.append("    at ").append(frame).append('\n');
        }
        return report.toString();
    }

    private static void awaitFailureCount(
            java.util.concurrent.atomic.AtomicInteger failures, int expected) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(1).toNanos();
        while (failures.get() < expected && System.nanoTime() < deadline) Thread.sleep(10);
        assertEquals(expected, failures.get());
    }

    @Test
    void providerRejectionRetainsOnlySafeReasons() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20));
                var handles = new HandleRegistry()) {
            for (String code : List.of("recipient_unavailable", "private detail")) {
                var request = broker.start(handles, "origin", "test.invalid", 22, "tester", interaction -> {
                    interaction.approveHostKey(false, "ssh-ed25519", "test-fingerprint", List.of());
                    throw new IllegalStateException();
                });
                request.initial();
                assertTrue(broker.providerRequests().reject(request.id, code));
                assertEquals("rejected", request.snapshot().get("status"));
                assertEquals(code.startsWith("private") ? "rejected" : code, request.snapshot().get("failureReason"));
                assertFalse(request.snapshot().toString().contains("private detail"));
            }
        }
    }

    @Test
    void workerDiagnosticsIncludeCauseAndFramesWithoutExceptionMessages() {
        var failure = new IllegalStateException("private-message", new java.io.IOException("private-cause"));
        var attempt = diagnose("fixture", interaction -> { throw failure; });
        assertSame(failure, assertThrows(IllegalStateException.class, () -> attempt.connect(null)));
        String report = reports.element();
        assertTrue(report.contains("IllegalStateException"));
        assertTrue(report.contains("Caused by java.io.IOException"));
        assertTrue(report.contains("LocalSshAuthenticationTest.java"));
        assertFalse(report.contains("private-"));
    }

    @Test
    void automaticProviderDoesNotReplaceAnExistingLegacyVault() throws Exception {
        Path state = directory.resolve("auth-hsm-vault");
        Files.createDirectories(state);
        Path legacyEntry = state.resolve("a".repeat(64));
        Files.writeString(legacyEntry, "existing ciphertext");
        assertNull(AuthHsmConfiguration.open(java.util.Map.of(), directory));
        assertEquals("existing ciphertext", Files.readString(legacyEntry));
        assertFalse(Files.exists(state.resolve(".platform-provider")));
    }

    @Test
    @Timeout(20)
    void answersPasswordOutsideMcpAndOnlyTheOriginatingSessionReceivesTheHandle() throws Exception {
        String original = System.getProperty("maverick.auth.known-hosts");
        String originalAuthDirectory = System.getProperty("maverick.auth.directory");
        System.setProperty("maverick.auth.directory", directory.resolve("auth").toString());
        int port;
        try (var probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = probe.getLocalPort();
        }
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var known = directory.resolve("known_hosts");
        Files.writeString(known, "[127.0.0.1]:" + port + " " + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey()) + "\n");
        System.setProperty("maverick.auth.known-hosts", known.toString());
        try (var server = new SshServer("127.0.0.1", port);
                var broker = new SshAuthenticationBroker(Duration.ofSeconds(12));
                var handles = new HandleRegistry();
                var manager = new LocalInteractionProvider(broker)) {
            server.addHostKey(key);
            server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
            server.start();
            var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
            var request = broker.start(handles, "origin", "127.0.0.1", port, "mcp", diagnose("password", interaction ->
                    MaverickSshAuthentication.connect(SshClientBuilder.create().withTarget("127.0.0.1", port)
                                    .withUsername("mcp").withConnectTimeout(Duration.ofSeconds(5)),
                            "127.0.0.1", port, null, teams, interaction, null)));
            for (int i = 0; i < 200 && !request.awaiting(); i++) Thread.sleep(20);
            assertEquals("authentication_required", request.publicStatus().get("status"));
            assertNull(broker.get(request.id, "other"));
            assertFalse(request.publicStatus().containsKey("challenge"));
            String challenge = request.details().get("challenge").toString();
            assertFalse(request.answer("incorrect-challenge", List.of("test-password")));
            Path record;
            try (var entries = Files.list(LocalInteractionProvider.root())) {
                record = entries.findFirst().orElseThrow();
            }
            var mapper = new tools.jackson.databind.ObjectMapper();
            var metadata = mapper.readTree(LocalInteractionProvider.readPrivate(record.resolve("instance.json")));
            String bearer = LocalInteractionProvider.readPrivate(record.resolve("access"));
            var uri = java.net.URI.create("http://127.0.0.1:" + metadata.path("port").asInt()
                    + "/requests/" + request.id + "/respond");
            var body = mapper.createObjectNode().put("challenge", challenge).put("retention", "SESSION");
            body.putObject("values").put("field-0", "test-password");
            try (var http = java.net.http.HttpClient.newHttpClient()) {
                var unauthorized = java.net.http.HttpRequest.newBuilder(uri)
                        .POST(java.net.http.HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body))).build();
                assertEquals(401, http.send(unauthorized, java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode());
                var authorized = java.net.http.HttpRequest.newBuilder(uri).header("Authorization", "Bearer " + bearer)
                        .POST(java.net.http.HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body))).build();
                assertEquals(204, http.send(authorized, java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode());
                assertEquals(409, http.send(authorized, java.net.http.HttpResponse.BodyHandlers.discarding()).statusCode());
            }
            assertFalse(request.answer(challenge, List.of("test-password")));
            for (int i = 0; i < 200 && "processing".equals(request.publicStatus().get("status")); i++) Thread.sleep(20);
            assertEquals("authenticated", request.publicStatus().get("status"));
            assertFalse(request.publicStatus().containsKey("pollAfterSeconds"));
            var first = request.snapshot();
            assertNotNull(first.get("sshHandle"));
            assertEquals(first.get("sshHandle"), request.snapshot().get("sshHandle"));
            assertFalse(handles.handlesBelongTo(first, "other"));
            assertTrue(handles.handlesBelongTo(first, "origin"));
            assertEquals(1, broker.credentials().size());
            assertFalse(broker.credentials().toString().contains("test-password"));
            var reused = broker.start(handles, "origin", "127.0.0.1", port, "mcp", diagnose("password-reuse", interaction ->
                    MaverickSshAuthentication.connect(SshClientBuilder.create().withTarget("127.0.0.1", port)
                                    .withUsername("mcp").withConnectTimeout(Duration.ofSeconds(5)),
                            "127.0.0.1", port, null, teams, interaction, null)));
            assertEquals("authenticated", AuthenticationWait.ready(reused).get("status"));
            broker.removeCredential(broker.credentials().getFirst().get("id").toString());
            assertTrue(broker.credentials().isEmpty());
        } finally {
            if (originalAuthDirectory == null) System.clearProperty("maverick.auth.directory");
            else System.setProperty("maverick.auth.directory", originalAuthDirectory);
            if (original == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", original);
        }
    }

    @Test
    @Timeout(10)
    void waitsForRelayUrlBeforeAskingUserAndRetainsSessionOwnership() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20));
                var handles = new HandleRegistry()) {
            var link = new java.util.concurrent.atomic.AtomicReference<String>();
            var waiting = new java.util.concurrent.CountDownLatch(1);
            var delivery = new java.util.concurrent.atomic.AtomicReference<InteractionProvider.Requests>();
            var relay = new InteractionProvider() {
                public String name() { return "test-relay"; }
                public AutoCloseable start(Requests requests) {
                    delivery.set(requests);
                    return () -> {};
                }
                public boolean preparesUrl(String id) { return true; }
                public java.util.Optional<String> userUrl(String id) {
                    waiting.countDown();
                    return java.util.Optional.ofNullable(link.get());
                }
            };
            var profile = "prf_" + "a".repeat(64);
            var routing = new FallbackInteractionProvider(relay, relay, () -> true);
            broker.setInteractionProvider(routing);
            try (var started = routing.start(broker.providerRequests())) {
                var request = broker.start(handles, "bridge:" + profile, "test.invalid", 22, "tester", interaction -> {
                    interaction.approveHostKey(false, "ssh-ed25519", "test-fingerprint", List.of());
                    throw new IllegalStateException();
                });
                var initial = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                    try { return request.initial(); }
                    catch (InterruptedException e) { throw new AssertionError(e); }
                });
                assertTrue(waiting.await(3, java.util.concurrent.TimeUnit.SECONDS));
                var pending = request.publicStatus();
                assertEquals("processing", pending.get("status"));
                assertFalse(pending.containsKey("message"));
                assertEquals(3, pending.get("pollAfterSeconds"));
                assertFalse(initial.isDone());
                var requests = delivery.get();
                assertEquals(request.id, requests.pending().getFirst().requestId());
                assertEquals(java.util.Optional.of(profile), requests.bridgeProfile(request.id));
                assertTrue(requests.bridgeProfile("unknown").isEmpty());
                link.set("https://relay.example/s/approval");
                requests.urlReady(request.id);
                var result = initial.get(2, java.util.concurrent.TimeUnit.SECONDS);
                assertEquals("authentication_required", result.get("status"));
                assertEquals(link.get(), result.get("authenticationUrl"));
                assertFalse(result.containsKey("command"));
                assertTrue(result.get("message").toString().contains("without waiting for a chat reply"));
                var before = requests.pending().getFirst();
                for (int poll = 0; poll < 3; poll++) {
                    var status = broker.get(request.id, "bridge:" + profile).publicStatus();
                    assertEquals(3, status.get("pollAfterSeconds"));
                    assertEquals(link.get(), status.get("authenticationUrl"));
                    assertEquals("authentication_required", status.get("status"));
                }
                assertEquals(before, requests.pending().getFirst());
                assertSame(request, broker.get(request.id, "bridge:" + profile));
                assertNull(broker.get(request.id, "other-session"));
                assertEquals(link.get(), request.snapshot().get("interactionUrl"));
                // The relay delivers host-key rejection through Requests.cancel.
                assertTrue(requests.cancel(request.id));
                var rejected = request.publicStatus();
                assertEquals("cancelled", rejected.get("status"));
                assertFalse(rejected.containsKey("pollAfterSeconds"));
                assertFalse(rejected.containsKey("authenticationUrl"));
            }
        }
    }

    @Test
    @Timeout(8)
    void cancellationAndExpiryReleaseWaitingAuthenticationWorkers() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(2))) {
            var released = new java.util.concurrent.CountDownLatch(2);
            var terminal = new java.util.concurrent.atomic.AtomicInteger();
            var audit = new SshAuthenticationBroker.ConnectionAudit() {
                @Override
                public void hostKeyDecision(boolean accepted) {
                    fail("Cancellation and expiry are not host-key decisions");
                }

                @Override
                public void succeeded(com.sshtools.client.SshClient client) {
                    fail("The fixture never authenticates");
                }

                @Override
                public void failed() {
                    terminal.incrementAndGet();
                }
            };
            SshAuthenticationBroker.Attempt attempt = interaction -> {
                interaction.verifiedHost("test-host-fingerprint");
                try {
                    interaction.keyPassphrase("test-key-identity", "Enter passphrase");
                    throw new AssertionError("The challenge should not receive a response");
                } finally {
                    released.countDown();
                }
            };
            var cancelled = broker.start(handles, "origin", "test.invalid", 22, "tester", audit, attempt);
            var expired = broker.start(handles, "origin", "test.invalid", 22, "tester", audit, attempt);
            assertEquals("authentication_required", cancelled.initial().get("status"));
            assertEquals("authentication_required", expired.initial().get("status"));
            cancelled.fail("cancelled");
            assertEquals("cancelled", cancelled.publicStatus().get("status"));
            assertFalse(cancelled.publicStatus().containsKey("pollAfterSeconds"));
            assertTrue(released.await(4, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals("expired", expired.publicStatus().get("status"));
            assertFalse(expired.publicStatus().containsKey("pollAfterSeconds"));
            assertFalse(cancelled.answer("stale", List.of("will-not-be-used")));
            long deadline = System.nanoTime() + java.time.Duration.ofSeconds(1).toNanos();
            while (terminal.get() < 2 && System.nanoTime() < deadline) Thread.sleep(10);
            assertEquals(2, terminal.get());
        }
    }

    @Test
    @Timeout(10)
    void retainsTypedTerminalReasonsWithoutChangingRepeatedPendingPolls() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(5))) {
            var trusted = broker.start(handles, "origin", "trusted.example", 22, "tester", interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new java.io.IOException("private trusted failure");
            });
            assertEquals("authentication_required", trusted.initial().get("status"));
            String trustedChallenge = trusted.interactiveChallenge().challengeId();
            for (int poll = 0; poll < 3; poll++) {
                Thread.sleep(100);
                assertEquals("authentication_required", trusted.publicStatus().get("status"));
                assertFalse(trusted.publicStatus().containsKey("failureReason"));
                assertEquals(trustedChallenge, trusted.interactiveChallenge().challengeId());
            }
            assertTrue(trusted.answer(trustedChallenge, List.of("trust")));
            assertEquals("failed", AuthenticationWait.ready(trusted).get("status"));
            assertEquals("connection_failed", trusted.publicStatus().get("failureReason"));
            assertEquals("connection_failed", broker.providerRequests().terminalReason(trusted.id));
            assertFalse(trusted.publicStatus().toString().contains("private trusted failure"));

            var rejected = broker.start(handles, "origin", "rejected.example", 22, "tester", interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new java.io.IOException("private rejected failure");
            });
            assertEquals("authentication_required", rejected.initial().get("status"));
            assertTrue(rejected.answer(rejected.interactiveChallenge().challengeId(), List.of("reject")));
            assertEquals("failed", AuthenticationWait.ready(rejected).get("status"));
            assertEquals("rejected", rejected.publicStatus().get("failureReason"));

            var timeout = broker.start(handles, "origin", "timeout.example", 22, "tester",
                    interaction -> { throw new java.util.concurrent.TimeoutException("private timeout"); });
            assertEquals("failed", AuthenticationWait.ready(timeout).get("status"));
            assertEquals("connection_timeout", timeout.publicStatus().get("failureReason"));

            var authenticatedTransport = broker.start(handles, "origin", "auth.example", 22, "tester", interaction -> {
                interaction.connection(null);
                throw new java.io.IOException("private authentication failure");
            });
            assertEquals("failed", AuthenticationWait.ready(authenticatedTransport).get("status"));
            assertEquals("authentication_failed", authenticatedTransport.publicStatus().get("failureReason"));

            var outstanding = broker.start(handles, "origin", "cancel.example", 22, "tester", interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new AssertionError("cancelled interaction released");
            });
            assertEquals("authentication_required", outstanding.initial().get("status"));
            assertTrue(broker.providerRequests().cancel(outstanding.id));
            assertEquals("cancelled", outstanding.publicStatus().get("status"));
            assertEquals("cancelled", outstanding.publicStatus().get("failureReason"));
        }

        try (var shortLived = new SshAuthenticationBroker(Duration.ofSeconds(1))) {
            var expired = shortLived.start(handles, "origin", "expired.example", 22, "tester", interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new AssertionError("expired interaction released");
            });
            assertEquals("authentication_required", expired.initial().get("status"));
            long deadline = System.nanoTime() + Duration.ofSeconds(4).toNanos();
            while ("authentication_required".equals(expired.publicStatus().get("status"))
                    && System.nanoTime() < deadline) {
                Thread.sleep(100);
            }
            assertEquals("expired", expired.publicStatus().get("status"));
            assertEquals("expired", expired.publicStatus().get("failureReason"));
        }
    }

    @Test
    void terminalTraceIsTheTruncatedUtf8Sha256() {
        String requestId = "8f7b2c31-4c50-4e77-9815-123456789abc";
        byte[] digest = assertDoesNotThrow(() -> java.security.MessageDigest.getInstance("SHA-256")
                .digest(requestId.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        String expected = java.util.HexFormat.of().formatHex(digest).substring(0, 16);
        assertEquals(expected, SshAuthenticationBroker.trace(requestId));
        assertTrue(SshAuthenticationBroker.trace(requestId).matches("[0-9a-f]{16}"));
    }

    @Test
    @Timeout(10)
    void sudoReturnsAnOwnedCommandResultWithOrWithoutAOneTimePrompt() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(8));
                var handles = new HandleRegistry()) {
            var noPrompt = broker.startShell("origin", "test.invalid", 22, "operator", "fingerprint",
                    () -> fail("Completed sudo was closed"), interaction -> java.util.Map.of("exitCode", 0));
            assertEquals("authenticated", noPrompt.initial().get("status"));
            assertEquals(0, ((java.util.Map<?,?>) noPrompt.snapshot().get("result")).get("exitCode"));

            var prompted = broker.startShell("origin", "test.invalid", 22, "operator", "fingerprint",
                    () -> fail("Completed sudo was closed"), interaction -> {
                        if (!interaction.request("sudo", List.of("Password for sudo as root")).equals(List.of("test-value"))) {
                            throw new IllegalStateException("Wrong test response");
                        }
                        return java.util.Map.of("exitCode", 7, "succeeded", false);
                    });
            assertEquals("authentication_required", prompted.initial().get("status"));
            assertNull(broker.get(prompted.id, "other"));
            assertEquals(List.of(InteractionProvider.Retention.ONCE), prompted.interactiveChallenge().retentionOptions());
            String challenge = prompted.interactiveChallenge().challengeId();
            assertTrue(prompted.answerFields(challenge, java.util.Map.of("field-0", "test-value"),
                    InteractionProvider.Retention.ONCE));
            assertEquals("authenticated", prompted.initial().get("status"));
            assertEquals(7, ((java.util.Map<?,?>) prompted.snapshot().get("result")).get("exitCode"));
            assertFalse(((java.util.Map<?,?>) prompted.snapshot().get("result")).toString().contains("test-value"));
        }
    }

    @Test
    @Timeout(8)
    void suShellIsHandedOffOnceAndAnUnclaimedShellIsClosed() throws Exception {
        var handedOff = new java.util.concurrent.atomic.AtomicInteger();
        var closed = new java.util.concurrent.CountDownLatch(1);
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(2));
                var handles = new HandleRegistry()) {
            var accepted = broker.startShellWithResult("owner", "test.invalid", 22, "operator", "fingerprint",
                    () -> fail("Handed-off shell must stay open"), interaction -> () -> {
                        handedOff.incrementAndGet();
                        return java.util.Map.of("childExpectShellHandle", "child");
                    });
            assertEquals("authenticated", accepted.initial().get("status"));
            assertEquals(1, handedOff.get());
            assertEquals("child", ((java.util.Map<?,?>) accepted.snapshot().get("result")).get("childExpectShellHandle"));
            assertEquals("child", ((java.util.Map<?,?>) accepted.snapshot().get("result")).get("childExpectShellHandle"));
            assertEquals(1, handedOff.get());

            var unclaimed = broker.startShellWithResult("owner", "test.invalid", 22, "operator", "fingerprint",
                    closed::countDown, interaction -> {
                        interaction.request("command-password", List.of("Password"));
                        return () -> java.util.Map.of("childExpectShellHandle", "unused");
                    });
            assertEquals("authentication_required", unclaimed.initial().get("status"));
            assertTrue(closed.await(4, java.util.concurrent.TimeUnit.SECONDS));
            assertEquals("expired", unclaimed.snapshot().get("status"));
            assertFalse(unclaimed.snapshot().containsKey("result"));
        }
    }

    @Test
    @Timeout(20)
    void initialProcessingResponseDoesNotCancelALateChallenge() throws Exception {
        var release = new java.util.concurrent.CountDownLatch(1);
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(15))) {
            var request = broker.startShell("origin", "test.invalid", 22, "operator", "fingerprint",
                    () -> {}, interaction -> {
                        release.await();
                        interaction.request("sudo", List.of("Password"));
                        return java.util.Map.of("exitCode", 0);
                    });
            try {
                assertEquals("processing", request.initial().get("status"));
                assertEquals("processing", broker.get(request.id, "origin").publicStatus().get("status"));
            } finally {
                release.countDown();
            }
            assertEquals("authentication_required", AuthenticationWait.ready(request).get("status"));
            assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of("test-value")));
            assertEquals("authenticated", AuthenticationWait.ready(request).get("status"));
        }
    }

    @Test
    @Timeout(60)
    void encryptedIdentityIsUnlockedInTheBrokerAndCanBeForgotten() throws Exception {
        String originalHome = System.getProperty("user.home");
        String originalKnownHosts = System.getProperty("maverick.auth.known-hosts");
        int port;
        try (var probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = probe.getLocalPort();
        }
        var serverKey = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var identity = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var sshDirectory = Files.createDirectory(directory.resolve(".ssh"));
        var known = sshDirectory.resolve("known_hosts");
        Files.writeString(known, "[127.0.0.1]:" + port + " "
                + SshKeyUtils.getOpenSSHFormattedKey(serverKey.getPublicKey()) + "\n");
        com.sshtools.common.publickey.SshPrivateKeyFileFactory.createFile(
                identity, "test-passphrase", sshDirectory.resolve("id_ed25519").toFile());

        System.setProperty("user.home", directory.toString());
        System.setProperty("maverick.auth.known-hosts", known.toString());
        try (var server = new SshServer("127.0.0.1", port);
                var broker = new SshAuthenticationBroker(Duration.ofSeconds(16))) {
            server.addHostKey(serverKey);
            server.addAuthenticator(new com.sshtools.server.InMemoryPublicKeyAuthenticator()
                    .addAuthorizedKey("mcp", identity.getPublicKey()));
            server.start();
            var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
            SshAuthenticationBroker.Attempt attempt = diagnose("encrypted-key", interaction ->
                    MaverickSshAuthentication.connect(SshClientBuilder.create().withTarget("127.0.0.1", port)
                                    .withUsername("mcp").withConnectTimeout(Duration.ofSeconds(5)),
                            "127.0.0.1", port, null, teams, interaction, null));
            var first = broker.start(handles, "origin", "127.0.0.1", port, "mcp", attempt);
            assertEquals("passphrase", AuthenticationWait.ready(first).get("authenticationMethod"));
            assertTrue(first.answer(first.details().get("challenge").toString(), List.of("test-passphrase"), true));
            assertEquals("authenticated", AuthenticationWait.ready(first).get("status"));
            var remembered = broker.credentials().getFirst();
            assertEquals("passphrase", remembered.get("method"));

            var second = broker.start(handles, "origin", "127.0.0.1", port, "mcp", attempt);
            assertEquals("authenticated", AuthenticationWait.ready(second).get("status"));
            broker.removeCredential(remembered.get("id").toString());

            var third = broker.start(handles, "origin", "127.0.0.1", port, "mcp", attempt);
            assertEquals("passphrase", AuthenticationWait.ready(third).get("authenticationMethod"));
            assertTrue(third.answer(third.details().get("challenge").toString(), List.of("wrong-passphrase"), true));
            assertEquals("failed", AuthenticationWait.ready(third).get("status"));
            assertTrue(broker.credentials().isEmpty());
            var keystore = directory.resolve("provisioned").resolve("hsm.p12");
            var software = java.util.Map.of("MAVERICK_AUTH_HSM_KEYSTORE", keystore.toString(),
                    "MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD", "test-keystore-password");
            var vaultState = directory.resolve("server-state").resolve("vault");
            String savedId;
            try (var saving = new SshAuthenticationBroker(Duration.ofSeconds(12), new AuthCredentialVault(vaultState, AuthHsmConfiguration.software(software)))) {
                var wrong = saving.start(handles, "origin", "127.0.0.1", port, "mcp", attempt);
                assertEquals("passphrase", AuthenticationWait.ready(wrong).get("authenticationMethod"));
                assertTrue(wrong.answer(wrong.details().get("challenge").toString(), List.of("wrong-passphrase"), false, true));
                assertEquals("failed", AuthenticationWait.ready(wrong).get("status"));
                assertTrue(saving.credentials().isEmpty());

                var good = saving.start(handles, "origin", "127.0.0.1", port, "mcp", attempt);
                assertEquals("passphrase", AuthenticationWait.ready(good).get("authenticationMethod"));
                assertEquals(true, good.details().get("canSave"));
                assertTrue(good.answer(good.details().get("challenge").toString(), List.of("test-passphrase"), false, true));
                assertEquals("authenticated", AuthenticationWait.ready(good).get("status"));
                var metadata = saving.credentials().getFirst();
                assertEquals("saved", metadata.get("retention"));
                assertFalse(metadata.toString().contains("test-passphrase"));
                savedId = metadata.get("id").toString();
                assertFalse(new String(Files.readAllBytes(vaultState.resolve(savedId)),
                        java.nio.charset.StandardCharsets.ISO_8859_1).contains("test-passphrase"));
            }
            try (var restarted = new SshAuthenticationBroker(Duration.ofSeconds(12), new AuthCredentialVault(vaultState, AuthHsmConfiguration.software(software)))) {
                assertEquals("authenticated", AuthenticationWait.ready(restarted.start(handles, "origin", "127.0.0.1", port, "mcp", attempt)).get("status"));
                restarted.removeCredential(savedId);
                assertTrue(restarted.credentials().isEmpty());
                assertEquals("passphrase", AuthenticationWait.ready(restarted.start(handles, "origin", "127.0.0.1", port, "mcp", attempt)).get("authenticationMethod"));
            }
        } finally {
            System.setProperty("user.home", originalHome);
            if (originalKnownHosts == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", originalKnownHosts);
        }
    }

    @Test
    void hsmVaultRejectsUnavailableProvidersAndTamperedEntries() throws Exception {
        var software = java.util.Map.of("MAVERICK_AUTH_HSM_KEYSTORE", directory.resolve("hsm").resolve("key.p12").toString(),
                "MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD", "test-keystore-password");
        assertThrows(java.io.IOException.class, () -> AuthHsmConfiguration.open(
                java.util.Map.of("MAVERICK_AUTH_HSM_PROVIDER", "pkcs11")));
        assertThrows(java.io.IOException.class, () -> AuthHsmConfiguration.open(
                java.util.Map.of("MAVERICK_AUTH_VAULT_KEY_FILE", "legacy")));
        var vaultPath = directory.resolve("vault");
        var vault = new AuthCredentialVault(vaultPath, AuthHsmConfiguration.software(software));
        String id = vault.id("credential-context");
        String other = vault.id("another-context");
        vault.save(id, new tools.jackson.databind.ObjectMapper().createObjectNode().put("secret", "test-secret"));
        var entry = vaultPath.resolve(id);
        var transplanted = vaultPath.resolve(other);
        Files.copy(entry, transplanted);
        assertThrows(java.io.IOException.class, () -> vault.read(other));
        byte[] tampered = Files.readAllBytes(entry);
        tampered[tampered.length / 2] ^= 1;
        Files.write(entry, tampered);
        assertThrows(java.io.IOException.class, () -> vault.read(id));
    }

    @Test
    @Timeout(8)
    void providerUsesTypedFieldsAndRejectsResponsesFromEarlierChallenges() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(5))) {
            var provider = broker.providerRequests();
            var received = new java.util.concurrent.CompletableFuture<List<String>>();
            var request = broker.start(handles, "origin", "test.invalid", 22, "tester", interaction -> {
                interaction.verifiedHost("test-fingerprint");
                var first = interaction.request("keyboard-interactive", List.of("Password", "Verification code"));
                var second = interaction.request("keyboard-interactive", List.of("Second verification code"));
                received.complete(List.of(first.get(0), first.get(1), second.getFirst()));
                throw new java.io.IOException("Test ends after the challenges");
            });
            assertEquals("authentication_required", request.initial().get("status"));
            var first = provider.pending().getFirst();
            assertEquals("test-fingerprint", first.hostFingerprint());
            assertEquals(List.of(InteractionProvider.Retention.ONCE), first.retentionOptions());
            assertEquals(List.of(
                    new InteractionProvider.Field("field-0", "Password", true),
                    new InteractionProvider.Field("field-1", "Verification code", true)), first.fields());
            var firstAnswers = java.util.Map.of("field-1", "first-code", "field-0", "password");
            assertFalse(provider.respond(first.requestId(), first.challengeId(), firstAnswers, InteractionProvider.Retention.SAVED));
            assertFalse(provider.respond(first.requestId(), first.challengeId(),
                    java.util.Map.of("field-0", "password", "unknown", "first-code"), InteractionProvider.Retention.ONCE));
            assertTrue(provider.respond(first.requestId(), first.challengeId(), firstAnswers, InteractionProvider.Retention.ONCE));

            assertEquals("additional_interaction_required", request.initial().get("status"));
            var second = provider.find(request.id).orElseThrow();
            var secondAnswers = java.util.Map.of("field-0", "second-code");
            assertFalse(provider.respond(second.requestId(), first.challengeId(), secondAnswers, InteractionProvider.Retention.ONCE));
            assertTrue(provider.respond(second.requestId(), second.challengeId(), secondAnswers, InteractionProvider.Retention.ONCE));
            assertEquals(List.of("password", "first-code", "second-code"), received.get(2, java.util.concurrent.TimeUnit.SECONDS));
        }
    }

    @Test
    void runtimeStartsAndClosesProgrammaticallySuppliedProviderWithoutLocalIpc() throws Exception {
        var started = new java.util.concurrent.atomic.AtomicBoolean();
        var closed = new java.util.concurrent.atomic.AtomicBoolean();
        var localDirectory = directory.resolve("local-ipc");
        String oldDirectory = System.getProperty("maverick.auth.directory");
        System.setProperty("maverick.auth.directory", localDirectory.toString());
        InteractionProvider provider = new InteractionProvider() {
            public String name() { return "test-provider"; }

            public AutoCloseable start(Requests requests) {
                assertTrue(requests.pending().isEmpty());
                assertTrue(requests.find("unknown").isEmpty());
                assertFalse(requests.cancel("unknown"));
                started.set(true);
                return () -> closed.set(true);
            }
        };
        var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
        try {
            try (var runtime = new McpRuntime(teams, (tool, parameters) -> java.util.Optional.empty(),
                    McpRuntime.Mode.STDIO, "127.0.0.1", 0, "/mcp")) {
                runtime.enableLocalAuthentication(Duration.ofMinutes(1), provider);
                assertTrue(started.get());
                assertFalse(Files.exists(localDirectory));
            }
            assertTrue(closed.get());
        } finally {
            if (oldDirectory == null) System.clearProperty("maverick.auth.directory");
            else System.setProperty("maverick.auth.directory", oldDirectory);
        }
    }

    @Test
    void hsmOutageLeavesNoPlaintextOrPartialReplacement() throws Exception {
        var software = java.util.Map.of("MAVERICK_AUTH_HSM_KEYSTORE", directory.resolve("hsm").resolve("key.p12").toString(),
                "MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD", "test-keystore-password");
        var working = AuthHsmConfiguration.software(software);
        var available = new java.util.concurrent.atomic.AtomicBoolean(true);
        var provider = new com.jadaptive.hsm.encrypt.HsmEncryptionProvider() {
            public int priority() { return working.priority(); }

            public String encrypt(String value) throws Exception {
                if (!available.get()) throw new java.io.IOException("Unavailable");
                return working.encrypt(value);
            }

            public String decrypt(String value) throws Exception {
                if (!available.get()) throw new java.io.IOException("Unavailable");
                return working.decrypt(value);
            }
        };
        var vault = new AuthCredentialVault(directory.resolve("vault"), provider);
        var id = vault.id("existing");
        var mapper = new tools.jackson.databind.ObjectMapper();
        vault.save(id, mapper.createObjectNode().put("secret", "original-value"));
        available.set(false);
        assertThrows(java.io.IOException.class, () -> vault.read(id));
        var replacement = mapper.createObjectNode().put("secret", "replacement-value");
        assertThrows(java.io.IOException.class, () -> vault.save(id, replacement));
        assertThrows(java.io.IOException.class, () -> vault.save(vault.id("new"), replacement));
        assertThrows(java.io.IOException.class, () -> new AuthCredentialVault(directory.resolve("unavailable"), provider));
        assertFalse(Files.exists(directory.resolve("unavailable")));
        available.set(true);
        assertEquals(List.of(id), vault.ids());
        assertEquals("original-value", vault.read(id).path("secret").asText());
    }

    @Test
    @Timeout(30)
    void approvesNewAndChangedHostKeyBeforeAskingForPassword() throws Exception {
        String original = System.getProperty("maverick.auth.known-hosts");
        var known = directory.resolve("known_hosts");
        System.setProperty("maverick.auth.known-hosts", known.toString());
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var rotated = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
        var hostDecisions = new java.util.concurrent.CopyOnWriteArrayList<Boolean>();
        var authentications = new java.util.concurrent.CopyOnWriteArrayList<String>();
        var hostAudit = new SshAuthenticationBroker.ConnectionAudit() {
            @Override
            public void hostKeyDecision(boolean accepted) {
                hostDecisions.add(accepted);
            }

            @Override
            public void succeeded(com.sshtools.client.SshClient client) {}

            @Override
            public void authentication(String method, boolean accepted, String publicKeyFingerprint) {
                authentications.add((accepted ? "Success" : "Failed") + ":" + method
                        + publicKeyFingerprint);
            }

            @Override
            public void failed() {}
        };
        try {
            try (var probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                int port = probe.getLocalPort();
                probe.close();
                var host = "[127.0.0.1]:" + port;
                try (var server = new SshServer("127.0.0.1", port);
                        var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
                    server.addHostKey(key);
                    server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
                    server.start();

                    var request = startHostKeyTestConnection(broker, teams, port, hostAudit);
                    var challenge = broker.providerRequests().find(request.id).orElseThrow();
                    assertEquals("host-key-new", challenge.method(), request.publicStatus().toString());
                    assertEquals(key.getPublicKey().getFingerprint(), challenge.hostFingerprint());
                    assertFalse(challenge.fields().getFirst().masked());
                    assertFalse(Files.exists(known));
                    assertFalse(broker.providerRequests().respond(request.id, challenge.challengeId(),
                            java.util.Map.of("field-0", "yes"), InteractionProvider.Retention.ONCE));
                    assertTrue(request.awaiting());
                    assertTrue(broker.providerRequests().respond(request.id, challenge.challengeId(),
                            java.util.Map.of("field-0", "trust"), InteractionProvider.Retention.ONCE));
                    assertEquals(List.of(true), hostDecisions);
                    var requestPassword = request.initial();
                    assertEquals("password", requestPassword.get("authenticationMethod"), requestPassword::toString);
                    assertTrue(Files.readString(known).contains(host + " " + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey())));
                    assertTrue(request.answer(request.details().get("challenge").toString(), List.of("test-password")));
                    assertEquals("authenticated", request.initial().get("status"));
                    assertEquals(List.of("Success:password"), authentications.stream()
                            .filter(value -> value.endsWith(":password")).toList());

                    var rejected = startHostKeyTestConnection(broker, teams, port, hostAudit);
                    assertEquals("password", rejected.initial().get("authenticationMethod"));
                    assertTrue(rejected.answer(rejected.details().get("challenge").toString(),
                            List.of("wrong-password")));
                    var fallback = AuthenticationWait.ready(rejected);
                    assertTrue(Set.of("additional_interaction_required", "failed")
                            .contains(fallback.get("status")), fallback::toString);
                    assertEquals(List.of("Success:password", "Failed:password"), authentications.stream()
                            .filter(value -> value.endsWith(":password")).toList());
                    int authenticationCount = authentications.size();
                    if ("additional_interaction_required".equals(fallback.get("status"))) {
                        assertTrue(broker.providerRequests().cancel(rejected.id));
                        assertEquals("cancelled", rejected.publicStatus().get("status"));
                    }
                    assertEquals(authenticationCount, authentications.size());
                    assertFalse(authentications.toString().contains("wrong-password"));
                }

                String oldEntry = host + ",example.test " + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey()) + "\n";
                Files.writeString(known, oldEntry);
                try (var server = new SshServer("127.0.0.1", port);
                        var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
                    server.addHostKey(rotated);
                    server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
                    server.start();
                    var rejected = startHostKeyTestConnection(broker, teams, port, hostAudit);
                    assertEquals("host-key-changed", rejected.initial().get("authenticationMethod"));
                    String rejectionChallenge = rejected.details().get("challenge").toString();
                    assertFalse(rejected.answer(rejectionChallenge, List.of("trust")));
                    assertTrue(rejected.awaiting());
                    assertTrue(rejected.answer(rejectionChallenge, List.of("reject")));
                    assertEquals(List.of(true, false), hostDecisions);
                    assertEquals("failed", rejected.initial().get("status"));
                    assertEquals(oldEntry, Files.readString(known));

                    var approved = startHostKeyTestConnection(broker, teams, port, hostAudit);
                    assertEquals("host-key-changed", approved.initial().get("authenticationMethod"));
                    var changed = broker.providerRequests().find(approved.id).orElseThrow();
                    assertEquals(rotated.getPublicKey().getFingerprint(), changed.hostFingerprint());
                    assertTrue(changed.fields().getFirst().label().contains(key.getPublicKey().getFingerprint()));
                    assertTrue(approved.answer(changed.challengeId(), List.of("replace")));
                    assertEquals(List.of(true, false, true), hostDecisions);
                    var approvedPassword = approved.initial();
                    assertEquals("password", approvedPassword.get("authenticationMethod"), approvedPassword::toString);
                    assertEquals("example.test " + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey()) + "\n"
                            + host + " " + SshKeyUtils.getOpenSSHFormattedKey(rotated.getPublicKey()) + "\n", Files.readString(known));
                }
            }
        } finally {
            if (original == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", original);
        }
    }

    @Test
    @Timeout(10)
    void auditsOnlyValidatedHostKeyDecisionsAndFinalizesEachAttemptOnce() throws Exception {
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(5))) {
            var decisions = new java.util.concurrent.CopyOnWriteArrayList<Boolean>();
            var failures = new java.util.concurrent.atomic.AtomicInteger();
            var audit = new SshAuthenticationBroker.ConnectionAudit() {
                @Override
                public void hostKeyDecision(boolean accepted) {
                    decisions.add(accepted);
                }

                @Override
                public void succeeded(com.sshtools.client.SshClient client) {
                    fail("The fixture never authenticates");
                }

                @Override
                public void failed() {
                    failures.incrementAndGet();
                }
            };

            var rejected = broker.start(handles, "origin", "alias.example", 2222, "tester", audit, interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new java.io.IOException("fixture failure");
            });
            assertEquals("authentication_required", rejected.initial().get("status"));
            var rejection = broker.providerRequests().find(rejected.id).orElseThrow();
            assertFalse(broker.providerRequests().respond(rejected.id, rejection.challengeId(),
                    java.util.Map.of("field-0", "yes"), InteractionProvider.Retention.ONCE));
            assertEquals(0, decisions.size());
            assertTrue(broker.providerRequests().respond(rejected.id, rejection.challengeId(),
                    java.util.Map.of("field-0", "reject"), InteractionProvider.Retention.ONCE));
            assertEquals("failed", AuthenticationWait.ready(rejected).get("status"));
            assertEquals(List.of(false), decisions);
            awaitFailureCount(failures, 1);
            for (int poll = 0; poll < 3; poll++) {
                assertEquals("failed", rejected.publicStatus().get("status"));
                rejected.snapshot();
            }
            assertEquals(1, failures.get());

            var trusted = broker.start(handles, "origin", "alias.example", 2222, "tester", audit, interaction -> {
                interaction.approveHostKey(true, "ssh-ed25519", "fingerprint", List.of("old"));
                throw new java.io.IOException("fixture failure");
            });
            assertEquals("authentication_required", trusted.initial().get("status"));
            var trust = broker.providerRequests().find(trusted.id).orElseThrow();
            assertTrue(broker.providerRequests().respond(trusted.id, trust.challengeId(),
                    java.util.Map.of("field-0", "replace"), InteractionProvider.Retention.ONCE));
            assertEquals("failed", AuthenticationWait.ready(trusted).get("status"));
            assertEquals(List.of(false, true), decisions);
            awaitFailureCount(failures, 2);

            var known = broker.start(handles, "origin", "alias.example", 2222, "tester", audit, interaction -> {
                interaction.verifiedHost("already-trusted-fingerprint");
                throw new java.io.IOException("fixture failure");
            });
            assertEquals("failed", AuthenticationWait.ready(known).get("status"));
            assertEquals(List.of(false, true), decisions);
            awaitFailureCount(failures, 3);

            var cancelled = broker.start(handles, "origin", "alias.example", 2222, "tester", audit, interaction -> {
                interaction.approveHostKey(false, "ssh-ed25519", "fingerprint", List.of());
                throw new java.io.IOException("fixture failure");
            });
            assertEquals("authentication_required", cancelled.initial().get("status"));
            assertTrue(broker.providerRequests().cancel(cancelled.id));
            assertEquals("cancelled", cancelled.publicStatus().get("status"));
            assertEquals(List.of(false, true), decisions);
            awaitFailureCount(failures, 4);
        }
    }

    @Test
    @Timeout(8)
    void revokedKeyCannotBeApprovedAndConcurrentFileEditIsPreserved() throws Exception {
        var known = directory.resolve("known_hosts");
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0).getPublicKey();
        String revoked = "@revoked example.test " + SshKeyUtils.getOpenSSHFormattedKey(key) + "\n";
        Files.writeString(known, revoked);
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(5))) {
            var revokedRequest = broker.start(handles, "origin", "example.test", 22, "mcp", interaction -> {
                assertFalse(new InteractiveHostKeys(known, "example.test", 22, interaction).verify(key));
                throw new java.io.IOException();
            });
            assertEquals("failed", revokedRequest.initial().get("status"));
            assertEquals(revoked, Files.readString(known));

            Files.delete(known);
            var request = broker.start(handles, "origin", "example.test", 22, "mcp", interaction -> {
                new InteractiveHostKeys(known, "example.test", 22, interaction).verify(key);
                throw new java.io.IOException();
            });
            assertEquals("host-key-new", request.initial().get("authenticationMethod"));
            String concurrent = "# Edited while verification was pending\n";
            Files.writeString(known, concurrent);
            assertTrue(request.answer(request.details().get("challenge").toString(), List.of("trust")));
            assertEquals("failed", request.initial().get("status"));
            assertEquals(concurrent, Files.readString(known));
        }
    }

    @Test
    void accountApprovalPrecedesAuthenticationAndBypassesKnownHosts() throws Exception {
        var pair = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var teams = new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams")));
        var host = "127.0.0.1";
        int port;
        try (var socket = new ServerSocket(0, 1, InetAddress.getByName(host))) {
            port = socket.getLocalPort();
        }
        try (var server = new SshServer(host, port);
                var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
            server.addHostKey(pair);
            server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "fixture".toCharArray()));
            server.start();
            var target = new SshConnectionGate.Target(host, port, null, null, null,
                    approval -> (ignored, key) -> {
                        try {
                            return approval.approve(key.getAlgorithm(), key.getFingerprint());
                        } catch (Exception error) {
                            return false;
                        }
                    });
            var request = broker.start(handles, "origin", host, port, "mcp", null, interaction ->
                    MaverickSshAuthentication.connect(SshClientBuilder.create().withTarget(host, port)
                            .withUsername("mcp").withConnectTimeout(Duration.ofSeconds(10)),
                            host, port, target, teams, interaction, null, null));
            request.initial();
            var challenge = broker.providerRequests().find(request.id).orElseThrow();
            assertEquals("host-key-account", challenge.method());
            assertEquals(pair.getPublicKey().getFingerprint(), challenge.hostFingerprint());
            assertTrue(broker.providerRequests().respond(request.id, challenge.challengeId(),
                    java.util.Map.of("field-0", "trust"), InteractionProvider.Retention.ONCE));
            assertEquals("password", request.initial().get("authenticationMethod"));
        }
    }

    private SshAuthenticationBroker.Request startHostKeyTestConnection(SshAuthenticationBroker broker,
            SshTeamsService teams, int port) throws Exception {
        return startHostKeyTestConnection(broker, teams, port, null);
    }

    private SshAuthenticationBroker.Request startHostKeyTestConnection(SshAuthenticationBroker broker,
            SshTeamsService teams, int port, SshAuthenticationBroker.ConnectionAudit audit) throws Exception {
        var request = broker.start(handles, "origin", "127.0.0.1", port, "mcp", audit, diagnose("host-key", interaction ->
                MaverickSshAuthentication.connect(SshClientBuilder.create().withTarget("127.0.0.1", port)
                                .withUsername("mcp").withConnectTimeout(Duration.ofSeconds(6)),
                        "127.0.0.1", port, null, teams, interaction, null, audit)));
        request.initial();
        return request;
    }
}
