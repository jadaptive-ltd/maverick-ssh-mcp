package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.net.ServerSocket;
import java.net.http.HttpRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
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
        try (var server = new SshServer("127.0.0.1", sshPort);
                var runtime = new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(directory.resolve("teams"))),
                        new DumbToolGate(), McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", "direct")) {
            server.addHostKey(key);
            server.addAuthenticator(new InMemoryPasswordAuthenticator().addUser("mcp", "test-password".toCharArray()));
            server.start();
            runtime.setPersistentStateDirectory(directory);
            runtime.setBridgeBearerTokenValidator("bridge"::equals);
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
            String id = (String) connect.get("requestId");
            assertNotNull(id, connect::toString);
            Map<String,Object> request = Map.of("requestId", id);
            assertEquals("authentication_required", AuthenticationWait.ready(() -> ok("ssh_auth_status", request)).get("status"));
            denied("bridge", BOB, "ssh_auth_cancel", request);
            denied("direct", ALICE, "ssh_auth_status", request);
            denied("bridge", null, "ssh_auth_status", request);
            var challenge = approvals.find(id).orElseThrow();
            assertTrue(approvals.respond(id, challenge.challengeId(), Map.of("field-0", "test-password"),
                    InteractionProvider.Retention.ONCE));
            assertEquals("authenticated",
                    AuthenticationWait.ready(() -> ok("ssh_auth_status", request)).get("status"));
            denied("bridge", BOB, "ssh_auth_complete", request);
            var completed = ok("ssh_auth_complete", request);
            assertNotNull(completed.get("sshHandle"), completed::toString);
            Map<String,Object> handle = Map.of("sshHandle", completed.get("sshHandle"));
            denied("bridge", BOB, "ssh_status", handle);
            denied("direct", ALICE, "ssh_status", handle);
            assertEquals(true, ok("ssh_status", handle).get("authenticated"));
            ok("ssh_close", handle);
        } finally {
            if (before == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", before);
        }
    }

    private void denied(String token, String caller, String tool, Map<String,Object> args) {
        var result = call(token, caller, tool, args);
        assertEquals(true, result.isError(), result::toString);
    }

    private Map<?,?> ok(String tool, Map<String,Object> args) {
        var result = call("bridge", ALICE, tool, args);
        assertFalse(Boolean.TRUE.equals(result.isError()), result::toString);
        return (Map<?,?>) result.structuredContent();
    }

    private McpSchema.CallToolResult call(String token, String caller, String tool, Map<String,Object> args) {
        var request = HttpRequest.newBuilder().header("Authorization", "Bearer " + token);
        if (caller != null) request.header("X-Jadaptive-Caller", caller);
        var transport = HttpClientStreamableHttpTransport.builder("http://127.0.0.1:" + port)
                .endpoint("/mcp").requestBuilder(request).build();
        try (var client = McpClient.sync(transport).build()) {
            client.initialize();
            return client.callTool(new McpSchema.CallToolRequest(tool, args));
        }
    }
}
