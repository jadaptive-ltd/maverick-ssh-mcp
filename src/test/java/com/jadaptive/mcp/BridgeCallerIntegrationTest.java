package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.net.ServerSocket;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.common.publickey.SshKeyPairGenerator;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.server.InMemoryPasswordAuthenticator;
import com.sshtools.server.SshServer;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class BridgeCallerIntegrationTest {
    private static final String ALICE = "prf_" + "a".repeat(64);
    private static final String BOB = "prf_" + "b".repeat(64);
    @TempDir Path directory;
    private InteractionProvider.Requests approvals;
    private int port;

    @Test
    @Timeout(60)
    void authenticationAndHandlesSurviveFreshSessionsOnlyForTheSameBridgeCaller() throws Exception {
        int sshPort;
        try (var probe = new ServerSocket(0)) {
            sshPort = probe.getLocalPort();
        }
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var known = directory.resolve("known_hosts");
        Files.writeString(known, "[127.0.0.1]:" + sshPort + " "
                + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey()) + System.lineSeparator());
        String before = System.setProperty("maverick.auth.known-hosts", known.toString());
        var audits = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();
        var lifecycle = new java.util.concurrent.atomic.AtomicInteger();
        try (var server = new SshServer("127.0.0.1", sshPort);
                var runtime = new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams"))),
                        new DumbToolGate(), McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", "direct")) {
            server.addHostKey(key);
            server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
            var home = Files.createDirectory(directory.resolve("sftp"));
            server.setFileFactory(connection -> com.sshtools.common.files.direct.NioFileFactory.NioFileFactoryBuilder
                    .create().withHome(home.toFile()).build());
            server.start();
            runtime.setPersistentStateDirectory(directory);
            runtime.setBridgeBearerTokenValidator("bridge"::equals);
            runtime.setSshAudit(new SshToolAudit.Listener() {
                @Override
                public void accept(SshToolAudit event) {
                    audits.add(event);
                }

                @Override
                public void connected(SshToolAudit.Connection connection) {
                    lifecycle.incrementAndGet();
                }

                @Override
                public void disconnected(SshToolAudit.Connection connection) {
                    lifecycle.incrementAndGet();
                }
            });
            runtime.enableLocalAuthentication(Duration.ofSeconds(45), new InteractionProvider() {
                public String name() { return "fixture"; }
                public AutoCloseable start(Requests requests) {
                    approvals = requests;
                    return () -> {};
                }
            });
            runtime.start();
            port = runtime.httpPort();
            var connect = ok("ssh_connect", Map.of("host", "127.0.0.1", "username", "mcp", "port", sshPort));
            String id = (String) connect.get("operationId");
            assertNotNull(id, connect::toString);
            Map<String,Object> request = Map.of("operationId", id);
            assertEquals("interaction_required", AuthenticationWait.ready(() -> ok("ssh_connect_complete", request)).get("status"));
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            var opened = audits.stream().filter(event -> "ssh_connect".equals(event.event())).findFirst()
                    .orElseThrow();
            assertConnectionContext(opened.context());
            assertEquals(new SshToolAudit.Actor("1", "Alice", "a@b"), opened.actor());
            denied("bridge", BOB, "ssh_operation_cancel", request);
            denied("direct", ALICE, "ssh_connect_complete", request);
            denied("bridge", null, "ssh_connect_complete", request);
            var challenge = approvals.find(id).orElseThrow();
            assertTrue(approvals.respond(id, challenge.challengeId(), Map.of("field-0", "test-password"),
                    InteractionProvider.Retention.ONCE));
            assertEquals("completed",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", request)).get("status"));
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            denied("bridge", BOB, "ssh_connect_complete", request);
            assertEquals("ssh_connect_complete", ok("ssh_connect_complete", request).get("pollTool"));
            denied("bridge", ALICE, "ssh_operation_status", request);
            var completed = ok("ssh_connect_complete", request);
            assertNotNull(completed.get("sshHandle"), completed::toString);
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            assertEquals("Success", opened.status());
            assertEquals("Bridge", opened.transport());
            assertEquals("127.0.0.1", opened.sourceIp());
            assertEquals("mcp@127.0.0.1:" + sshPort, opened.target());
            var authentication = audits.stream().filter(event -> "ssh_authentication".equals(event.event()))
                    .filter(event -> "method password".equals(event.context()))
                    .findFirst().orElseThrow();
            assertEquals(opened.actor(), authentication.actor());
            assertEquals("Success", authentication.status());
            assertEquals("method password", authentication.context());
            assertFalse(audits.toString().contains("test-password"));
            assertEquals("completed", ok("ssh_connect_complete", request).get("status"));
            assertNotNull(ok("ssh_connect_complete", request).get("sshHandle"));
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            Map<String,Object> handle = Map.of("sshHandle", completed.get("sshHandle"));
            denied("bridge", BOB, "ssh_status", handle);
            denied("bridge", BOB, "ssh_exec", Map.of(
                    "sshHandle", completed.get("sshHandle"), "command", "true"));
            denied("direct", ALICE, "ssh_status", handle);
            denied("direct", ALICE, "ssh_exec", Map.of(
                    "sshHandle", completed.get("sshHandle"), "command", "true"));
            var foreignAttempts = audits.stream().filter(event -> "ssh_status".equals(event.event()))
                    .filter(event -> "Failed".equals(event.status())).toList();
            assertEquals(2, foreignAttempts.size(), foreignAttempts::toString);
            assertTrue(foreignAttempts.stream().allMatch(event -> "Unknown".equals(event.target())
                    && event.context().isEmpty()), foreignAttempts::toString);
            assertEquals(true, ok("ssh_status", handle).get("authenticated"));
            checkFileAudits(handle, audits);
            long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while ((lifecycle.get() < 2
                    || audits.stream().noneMatch(event -> "ssh_disconnected".equals(event.event())))
                    && System.nanoTime() < deadline) Thread.sleep(20);
            assertEquals(2, lifecycle.get());
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            assertEquals(1, audits.stream().filter(event -> "ssh_disconnected".equals(event.event())).count());
            denied("bridge", ALICE, "ssh_status", handle);
            denied("bridge", ALICE, "ssh_exec", Map.of(
                    "sshHandle", completed.get("sshHandle"), "command", "true"));
            for (String eventName : List.of("ssh_status", "ssh_exec")) {
                var failed = audits.stream().filter(event -> eventName.equals(event.event()))
                        .filter(event -> "Failed".equals(event.status()))
                        .filter(event -> opened.target().equals(event.target())).toList();
                assertEquals(1, failed.size(), audits::toString);
                assertEquals(opened.target(), failed.getFirst().target());
            }
            var disconnected = audits.stream().filter(event -> "ssh_disconnected".equals(event.event()))
                    .findFirst().orElseThrow();
            assertEquals(opened.source(), disconnected.source());
            assertEquals(opened.sourceIp(), disconnected.sourceIp());
            assertEquals(opened.transport(), disconnected.transport());
            assertEquals(opened.target(), disconnected.target());
            assertEquals(opened.actor(), disconnected.actor());
            assertDisconnectContext(disconnected.context());
            assertEquals(0, audits.stream().filter(event -> "ssh_host_key".equals(event.event())).count());
            assertTrue(audits.stream().filter(event -> "ssh_connect".equals(event.event()))
                    .allMatch(event -> "Success".equals(event.status()) || "Failed".equals(event.status())));
        } finally {
            if (before == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", before);
        }
    }

    @Test
    @Timeout(60)
    void auditsExplicitHostKeyRejectAndTrustAtTheValidatedBrokerAnswer() throws Exception {
        int sshPort;
        try (var probe = new ServerSocket(0)) {
            sshPort = probe.getLocalPort();
        }
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var known = directory.resolve("decision-known-hosts");
        String before = System.setProperty("maverick.auth.known-hosts", known.toString());
        var audits = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();
        try (var server = new SshServer("127.0.0.1", sshPort);
                var runtime = new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(
                        directory.resolve("decision-teams"))),
                        new DumbToolGate(), McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", "direct")) {
            server.addHostKey(key);
            server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
            server.start();
            runtime.setPersistentStateDirectory(directory);
            runtime.setBridgeBearerTokenValidator("bridge"::equals);
            runtime.setSshAudit(audits::add);
            runtime.enableLocalAuthentication(Duration.ofSeconds(45), new InteractionProvider() {
                public String name() { return "decision-fixture"; }
                public AutoCloseable start(Requests requests) {
                    approvals = requests;
                    return () -> {};
                }
            });
            runtime.start();
            port = runtime.httpPort();

            var rejected = ok("ssh_connect",
                    Map.of("host", "127.0.0.1", "username", "mcp", "port", sshPort));
            String rejectedId = rejected.get("operationId").toString();
            Map<String,Object> rejectedRequest = Map.of("operationId", rejectedId);
            assertEquals("host-key-new",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", rejectedRequest))
                            .get("authenticationMethod"));
            var rejection = approvals.find(rejectedId).orElseThrow();
            assertFalse(approvals.respond(rejectedId, rejection.challengeId(),
                    Map.of("field-0", "invalid"), InteractionProvider.Retention.ONCE));
            assertEquals(0, audits.stream().filter(event -> "ssh_host_key".equals(event.event())).count());
            assertTrue(approvals.respond(rejectedId, rejection.challengeId(),
                    Map.of("field-0", "reject"), InteractionProvider.Retention.ONCE));
            assertEquals("rejected", AuthenticationWait.ready(() -> ok("ssh_connect_complete", rejectedRequest))
                    .get("status"));
            assertEquals("rejected", ok("ssh_connect_complete", rejectedRequest).get("failureReason"));
            awaitAudits(audits, "ssh_connect", 1);
            assertEquals(1, audits.stream().filter(event -> "ssh_host_key".equals(event.event())).count());
            var hostRejected = audits.stream().filter(event -> "ssh_host_key".equals(event.event()))
                    .findFirst().orElseThrow();
            assertEquals("Failed", hostRejected.status());
            assertEquals(SshAuditMetadata.fingerprint(key.getPublicKey()), hostRejected.context());
            assertEquals("Bridge", hostRejected.transport());
            assertEquals("mcp@127.0.0.1:" + sshPort, hostRejected.target());
            for (int poll = 0; poll < 3; poll++) ok("ssh_connect_complete", rejectedRequest);
            assertEquals(1, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());

            var trusted = ok("ssh_connect",
                    Map.of("host", "127.0.0.1", "username", "mcp", "port", sshPort));
            String trustedId = trusted.get("operationId").toString();
            Map<String,Object> trustedRequest = Map.of("operationId", trustedId);
            assertEquals("host-key-new",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", trustedRequest))
                            .get("authenticationMethod"));
            var trust = approvals.find(trustedId).orElseThrow();
            for (int poll = 0; poll < 3; poll++) {
                var pending = ok("ssh_connect_complete", trustedRequest);
                assertEquals("host-key-new", pending.get("authenticationMethod"), pending::toString);
                assertFalse(pending.containsKey("failureReason"), pending::toString);
                assertEquals(trust.challengeId(), approvals.find(trustedId).orElseThrow().challengeId());
                if (poll < 2) Thread.sleep(150);
            }
            assertTrue(approvals.respond(trustedId, trust.challengeId(),
                    Map.of("field-0", "trust"), InteractionProvider.Retention.ONCE));
            assertEquals("password",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", trustedRequest))
                            .get("authenticationMethod"));
            assertEquals(2, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            var password = approvals.find(trustedId).orElseThrow();
            assertTrue(approvals.respond(trustedId, password.challengeId(),
                    Map.of("field-0", "test-password"), InteractionProvider.Retention.ONCE));
            assertEquals("completed",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", trustedRequest)).get("status"));
            assertEquals(2, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            var completed = ok("ssh_connect_complete", trustedRequest);
            assertNotNull(completed.get("sshHandle"));
            ok("ssh_close", Map.of("sshHandle", completed.get("sshHandle")));

            var hostEvents = audits.stream().filter(event -> "ssh_host_key".equals(event.event())).toList();
            assertEquals(2, hostEvents.size(), hostEvents::toString);
            assertEquals("Failed", hostEvents.get(0).status());
            assertEquals("Success", hostEvents.get(1).status());
            String expectedFingerprint = SshAuditMetadata.fingerprint(key.getPublicKey());
            assertEquals(List.of(expectedFingerprint, expectedFingerprint),
                    hostEvents.stream().map(SshToolAudit::context).toList());
            assertEquals(2, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            assertEquals("Failed", audits.stream().filter(event -> "ssh_connect".equals(event.event()))
                    .findFirst().orElseThrow().status());
            assertEquals("Success", audits.stream().filter(event -> "ssh_connect".equals(event.event()))
                    .reduce((first, second) -> second).orElseThrow().status());

            var failedAuthentication = ok("ssh_connect",
                    Map.of("host", "127.0.0.1", "username", "mcp", "port", sshPort));
            String failedId = failedAuthentication.get("operationId").toString();
            Map<String,Object> failedRequest = Map.of("operationId", failedId);
            assertEquals("password",
                    AuthenticationWait.ready(() -> ok("ssh_connect_complete", failedRequest))
                            .get("authenticationMethod"));
            assertEquals(3, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            var failedPassword = approvals.find(failedId).orElseThrow();
            assertTrue(approvals.respond(failedId, failedPassword.challengeId(),
                    Map.of("field-0", "wrong-password"), InteractionProvider.Retention.ONCE));
            var fallback = AuthenticationWait.ready(() -> ok("ssh_connect_complete", failedRequest));
            assertTrue(java.util.Set.of("interaction_required", "failed")
                    .contains(fallback.get("status")), fallback::toString);
            awaitAudits(audits, "ssh_authentication", 2);
            var authenticationEvents = audits.stream()
                    .filter(event -> "ssh_authentication".equals(event.event()))
                    .filter(event -> "method password".equals(event.context())).toList();
            assertEquals(List.of("Success", "Failed"),
                    authenticationEvents.stream().map(SshToolAudit::status).toList());
            assertTrue(authenticationEvents.stream()
                    .allMatch(event -> "method password".equals(event.context())));
            if ("interaction_required".equals(fallback.get("status"))) {
                ok("ssh_operation_cancel", failedRequest);
                assertEquals("cancelled", ok("ssh_connect_complete", failedRequest).get("status"));
            }
            assertEquals(2, audits.stream().filter(event -> "ssh_authentication".equals(event.event()))
                    .count());
            assertEquals(3, audits.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            assertFalse(audits.toString().contains("wrong-password"));
        } finally {
            if (before == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", before);
        }
    }

    private void denied(String token, String caller, String tool, Map<String,Object> args) {
        var result = call(token, caller, tool, args);
        assertEquals(true, result.isError(), result::toString);
    }

    private void checkFileAudits(Map<String,Object> ssh, List<SshToolAudit> audits) {
        Object session = ok("sftp_open", Map.of("sshHandle", ssh.get("sshHandle"), "remotePath", ".")).get("sftpHandle");
        Object first = ok("sftp_file_open", Map.of("sftpHandle", session, "path", "sample",
                "write", true, "create", true, "truncate", true)).get("sftpFileHandle");
        ok("sftp_file_write", Map.of("sftpFileHandle", first, "offset", 0, "data", "é", "base64", false));
        ok("sftp_file_write", Map.of("sftpFileHandle", first, "offset", 2, "data", "AQID"));
        Object second = ok("sftp_file_open", Map.of("sftpHandle", session, "path", "sample")).get("sftpFileHandle");
        ok("sftp_file_read", Map.of("sftpFileHandle", second, "offset", 0, "length", 32, "base64", true));
        ok("sftp_file_read", Map.of("sftpFileHandle", second, "offset", 5, "length", 32));
        ok("sftp_file_close", Map.of("sftpFileHandle", first));
        ok("ssh_close", ssh); // Cascade through the SFTP session to the remaining file.
        assertEquals(List.of(
                "sftp_file_open sample read=true write=true create=true truncate=true append=false",
                "sftp_file_open sample read=true write=false create=false truncate=false append=false",
                "sftp_file_close sample writtenBytes=5 readBytes=0",
                "sftp_file_close sample writtenBytes=0 readBytes=5"),
                audits.stream().filter(e -> e.event().startsWith("sftp_file_"))
                        .map(e -> e.event() + " " + e.context()).toList());
    }

    private Map<?,?> ok(String tool, Map<String,Object> args) {
        var result = call("bridge", ALICE, tool, args);
        assertFalse(Boolean.TRUE.equals(result.isError()), result::toString);
        return (Map<?,?>) result.structuredContent();
    }

    private McpSchema.CallToolResult call(String token, String caller, String tool, Map<String,Object> args) {
        var request = HttpRequest.newBuilder().header("Authorization", "Bearer " + token);
        if (ALICE.equals(caller)) request.header("X-Jadaptive-Audit", "MQ.QWxpY2U.YUBi");
        if (caller != null) request.header("X-Jadaptive-Caller", caller);
        var transport = HttpClientStreamableHttpTransport.builder("http://127.0.0.1:" + port)
                .endpoint("/mcp").requestBuilder(request).build();
        try (var client = McpClient.sync(transport).build()) {
            client.initialize();
            return client.callTool(new McpSchema.CallToolRequest(tool, args));
        }
    }

    private static void awaitAudits(java.util.List<SshToolAudit> audits, String event, long count)
            throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (audits.stream().filter(audit -> event.equals(audit.event())).count() < count
                && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
    }

    private static void assertConnectionContext(String context) {
        var lines = context.lines().toList();
        assertEquals(6, lines.size(), context);
        assertTrue(lines.get(0).matches("identifier: [^\\r\\n]+"), context);
        assertTrue(lines.get(1).matches("security: (NONE|WEAK|STRONG|PARANOID)"), context);
        assertTrue(lines.get(2).matches("algorithm: [A-Za-z0-9@._+:\\-]+"), context);
        assertTrue(lines.get(3).matches("host key algorithm: [A-Za-z0-9@._+:\\-]+"), context);
        assertTrue(lines.get(4).matches(
                "server->client cipher: [^ ]+ MAC: [^ ]+ compression: [^ ]+"), context);
        assertTrue(lines.get(5).matches(
                "client->server cipher: [^ ]+ MAC: [^ ]+ compression: [^ ]+"), context);
    }

    private static void assertDisconnectContext(String context) {
        assertTrue(context.matches(
                "input bytes: \\d+\\noutput bytes: \\d+\\nconnected for: [\\d.]+ seconds?"),
                context);
    }
}
