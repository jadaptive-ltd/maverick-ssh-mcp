package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.common.publickey.SshKeyPairGenerator;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.server.InMemoryPasswordAuthenticator;
import com.sshtools.server.SshServer;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;

class McpToolsetSshConnectGateTest {

    @TempDir
    Path tempDir;

    @Test
    void parsesEndpointsWithoutConfusingIpv6OrChangingAnExplicitPort() {
        for (String endpoint : java.util.List.of("box:2222", "[::1]:2222")) {
            var args = new java.util.HashMap<String,Object>();
            args.put("host", endpoint);
            McpToolset.parseEndpoint(args);
            assertEquals(endpoint.startsWith("[") ? "::1" : "box", args.get("host"));
            assertEquals(2222, args.get("port"));
        }
        var ipv6 = new java.util.HashMap<String,Object>(Map.of("host", "2001:db8::1"));
        McpToolset.parseEndpoint(ipv6);
        assertEquals(Map.of("host", "2001:db8::1"), ipv6);
        for (String bad : java.util.List.of("box:22", "box:0", "box:65536", "box:", "[::1]oops")) {
            var args = new java.util.HashMap<String,Object>(Map.of("host", bad, "port", 2222));
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> McpToolset.parseEndpoint(args));
        }
    }

    @Test
    void connectionPolicyCanRequestSanitizedConfirmation() throws Exception {
        ToolGate gate = (tool, parameters) -> tool == StandardGatedTool.SSH_CONNECT
                ? Optional.of("Confirmation required by connection policy.")
                : Optional.empty();
        var events = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();

        try (McpRuntime runtime = new McpRuntime(
                new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir)),
                gate,
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null)) {
            runtime.setSshAudit(events::add);
            runtime.start();
            HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp")
                    .build();

            try (McpSyncClient client = McpClient.sync(transport).build()) {
                client.initialize();
                McpSchema.CallToolResult result = client.callTool(new McpSchema.CallToolRequest("ssh_connect", Map.of(
                        "host", "server.example.test",
                        "username", "deploy",
                        "password", "super-secret",
                        "privateKeyPassphrase", "also-secret")));

                assertTrue(Boolean.TRUE.equals(result.isError()));
                assertFalse(result.toString().contains("super-secret"));
                assertFalse(result.toString().contains("also-secret"));
                assertTrue(events.isEmpty(), events::toString);
                result = client.callTool(new McpSchema.CallToolRequest("ssh_connect", Map.of(
                        "host", "server.example.test", "username", "deploy")));
                assertFalse(Boolean.TRUE.equals(result.isError()));
                assertTrue(events.isEmpty(), events::toString);
                @SuppressWarnings("unchecked")
                Map<String, Object> payload = (Map<String, Object>) result.structuredContent();
                @SuppressWarnings("unchecked")
                Map<String, Object> arguments = (Map<String, Object>) payload.get("arguments");
                assertFalse(arguments.containsKey("password"));
                assertFalse(arguments.containsKey("privateKeyPassphrase"));
                assertTrue(payload.get("next").toString().contains("confirm=true"));

                McpSchema.Tool sshConnect = client.listTools().tools().stream()
                        .filter(tool -> "ssh_connect".equals(tool.name()))
                        .findFirst()
                        .orElseThrow();
                @SuppressWarnings("unchecked")
                Map<String, Object> properties = (Map<String, Object>) sshConnect.inputSchema().get("properties");
                assertFalse(properties.containsKey("password"));
                assertFalse(properties.containsKey("privateKeyPath"));
                assertTrue(properties.containsKey("confirm"));
                assertTrue(properties.containsKey("idleConnectionTimeoutSeconds"));
                @SuppressWarnings("unchecked")
                Map<String, Object> idleTimeout =
                        (Map<String, Object>) properties.get("idleConnectionTimeoutSeconds");
                assertTrue(idleTimeout.containsKey("minimum"));
            }
        }
    }
    @Test
    void rejectsUnknownSshConnectionAndHidesUnmanagedTools() throws Exception {
        var attempted = new java.util.concurrent.atomic.AtomicBoolean();
        var events = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();
        try (var runtime = new McpRuntime(new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir)),
                null, McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", null)) {
            runtime.setSshConnectionGate(new SshConnectionGate() {
                @Override
                public Target authorize(String host, Integer port, String username) throws ToolPermissionDenied {
                    attempted.set(true);
                    throw new ToolPermissionDenied("Unknown alias");
                }

                @Override
                public boolean allowsUnmanagedIo() {
                    return false;
                }
            });
            runtime.setSshAudit(events::add);
            runtime.start();
            var transport = HttpClientStreamableHttpTransport.builder("http://127.0.0.1:" + runtime.httpPort())
                    .endpoint("/mcp").build();
            try (var client = McpClient.sync(transport).build()) {
                client.initialize();
                var result = client.callTool(new McpSchema.CallToolRequest("ssh_connect",
                        Map.of("host", "unknown", "username", "coder")));
                assertTrue(attempted.get());
                assertTrue(Boolean.TRUE.equals(result.isError()));
                assertFalse(client.listTools().tools().stream().map(McpSchema.Tool::name)
                        .anyMatch(name -> name.startsWith("socket_") || name.startsWith("tunnel_")
                                || name.startsWith("scp_")));
                assertEquals(1, events.size(), events::toString);
                assertEquals("ssh_connect", events.getFirst().event());
                assertEquals("Failed", events.getFirst().status());
                assertEquals("coder@unknown:22", events.getFirst().target());
            }
        }
    }

    @Test
    void connectionAuditsStartAtKeyExchangeAndObserveAuthenticationAndDisconnect() throws Exception {
        int sshPort;
        try (var probe = new ServerSocket(0)) {
            sshPort = probe.getLocalPort();
        }
        var key = SshKeyPairGenerator.generateKeyPair("ssh-ed25519", 0);
        var known = tempDir.resolve("direct-known-hosts");
        Files.writeString(known, "[127.0.0.1]:" + sshPort + " "
                + SshKeyUtils.getOpenSSHFormattedKey(key.getPublicKey()) + System.lineSeparator());
        String originalKnownHosts = System.setProperty("maverick.auth.known-hosts", known.toString());
        var events = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();
        var lifecycle = new java.util.concurrent.atomic.AtomicInteger();
        try (var server = new SshServer("127.0.0.1", sshPort);
                var runtime = new McpRuntime(new SshTeamsService(
                        SshTeamsDeviceStore.forPath(tempDir.resolve("direct-teams"))),
                        (tool, parameters) -> {
                            if (tool == StandardGatedTool.SSH_CONNECT && "fixture".equals(parameters.get("host"))) {
                                assertEquals("coder", parameters.get("username"));
                                assertEquals(sshPort, parameters.get("port"));
                                assertFalse(parameters.containsKey("password"));
                            }
                            return Optional.empty();
                        }, McpRuntime.Mode.HTTP, "127.0.0.1", 0, "/mcp", null)) {
            server.addHostKey(key);
            server.addAuthenticator(new InMemoryPasswordAuthenticator()
                    .addUser("coder", "test-password".toCharArray()));
            server.start();
            var accounts = new SshServerAccess(new FileLocalAccessStore(tempDir.resolve("accounts")));
            var account = new tools.jackson.databind.ObjectMapper().createObjectNode()
                    .put("alias", "fixture").put("host", "127.0.0.1").put("port", sshPort)
                    .put("username", "coder").put("password", "test-password");
            accounts.add(account);
            accounts.add(account.put("alias", "fixture-bad").put("username", "other").put("password", "wrong"));
            runtime.setSshConnectionGate(accounts);
            runtime.setSshAudit(new SshToolAudit.Listener() {
                @Override
                public void accept(SshToolAudit event) {
                    events.add(event);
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
            runtime.start();
            var transport = HttpClientStreamableHttpTransport
                    .builder("http://127.0.0.1:" + runtime.httpPort()).endpoint("/mcp").build();
            try (var client = McpClient.sync(transport).build()) {
                client.initialize();
                var connect = client.listTools().tools().stream()
                        .filter(tool -> "ssh_connect".equals(tool.name())).findFirst().orElseThrow();
                assertEquals(java.util.List.of("host"), connect.inputSchema().get("required"));
                var connected = client.callTool(new McpSchema.CallToolRequest("ssh_connect",
                        Map.of("host", "fixture")));
                assertFalse(Boolean.TRUE.equals(connected.isError()), connected::toString);
                @SuppressWarnings("unchecked")
                var payload = (Map<String, Object>) connected.structuredContent();
                assertEquals(1, events.stream().filter(event -> "ssh_connect".equals(event.event())).count());
                var opened = events.stream().filter(event -> "ssh_connect".equals(event.event()))
                        .findFirst().orElseThrow();
                assertEquals("Success", opened.status());
                assertEquals("coder@fixture:" + sshPort, opened.target());
                assertEquals("Direct", opened.transport());
                assertTrue(opened.context().startsWith("identifier: SSH-2.0-"));
                assertEquals(6, opened.context().lines().count());
                assertTrue(opened.context().lines().toList().get(1).matches("security: (NONE|WEAK|STRONG|PARANOID)"), opened.context());
                assertTrue(opened.context().lines().toList().get(2).startsWith("algorithm: "));
                assertTrue(opened.context().lines().toList().get(3).startsWith("host key algorithm: "));
                assertTrue(opened.context().lines().toList().get(4).startsWith("server->client cipher: "));
                assertTrue(opened.context().lines().toList().get(5).startsWith("client->server cipher: "));
                var authentication = events.stream()
                        .filter(event -> "ssh_authentication".equals(event.event()))
                        .filter(event -> "method password".equals(event.context()))
                        .findFirst().orElseThrow();
                assertEquals("Success", authentication.status());
                assertEquals("method password", authentication.context());

                var closed = client.callTool(new McpSchema.CallToolRequest("ssh_close",
                        Map.of("sshHandle", payload.get("sshHandle"))));
                assertFalse(Boolean.TRUE.equals(closed.isError()), closed::toString);

                var rejected = client.callTool(new McpSchema.CallToolRequest("ssh_connect",
                        Map.of("host", "fixture-bad", "username", "other")));
                assertTrue(Boolean.TRUE.equals(rejected.isError()), rejected::toString);
                assertEquals(2, events.stream().filter(event -> "ssh_connect".equals(event.event())).count());
                assertEquals("Failed", events.stream()
                        .filter(event -> "ssh_authentication".equals(event.event()))
                        .filter(event -> "method password".equals(event.context()))
                        .reduce((first, second) -> second).orElseThrow().status());
                assertFalse(events.toString().contains("wrong-password"));
            }
            long deadline = System.nanoTime() + java.time.Duration.ofSeconds(5).toNanos();
            while ((lifecycle.get() < 4
                    || events.stream().filter(event -> "ssh_disconnected".equals(event.event())).count() < 2)
                    && System.nanoTime() < deadline) Thread.sleep(20);
            assertEquals(4, lifecycle.get());
            assertEquals(2, events.stream().filter(event -> "ssh_connect".equals(event.event())).count());
            assertEquals(2, events.stream().filter(event -> "ssh_disconnected".equals(event.event())).count());
            assertTrue(events.stream().filter(event -> "ssh_disconnected".equals(event.event()))
                    .allMatch(event -> event.context().matches(
                            "input bytes: \\d+\\noutput bytes: \\d+\\n"
                                    + "connected for: [\\d.]+ seconds?")));
        } finally {
            if (originalKnownHosts == null) System.clearProperty("maverick.auth.known-hosts");
            else System.setProperty("maverick.auth.known-hosts", originalKnownHosts);
        }
    }

}
