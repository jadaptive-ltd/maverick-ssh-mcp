package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

class SshTeamServiceIntegrationTest {

    @TempDir
    Path tempDir;

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void rejectsInsecureEnrollmentBeforeNetworkAccess() throws Exception {
        var service = new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir));
        for (String url : java.util.List.of("http://example.org", "https://user@example.org",
                "https://example.org?key=value", "file:///tmp/test")) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> service.enroll(url, "test"));
        }
        assertTrue(service.registeredServer().isEmpty());
    }

    @Test
    void registerAndRevokeDeviceAgainstMockApi() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth2/device_authorization", ex -> json(ex, 200,
                "{\"device_code\":\"dev-1\",\"user_code\":\"ABCD\",\"verification_uri\":\"http://127.0.0.1/verify\",\"verification_uri_complete\":\"http://127.0.0.1/verify?user_code=ABCD\",\"expires_in\":120}"));
        server.createContext("/oauth2/token", ex -> json(ex, 200,
                "{\"access_token\":\"token-1\",\"refresh_token\":\"refresh-1\",\"expires_in\":3600}"));
        server.createContext("/api/v1/devices/device-1", ex -> {
            if (!"DELETE".equals(ex.getRequestMethod())) {
                json(ex, 405, "{}");
                return;
            }
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        SshTeamsDeviceStore store = SshTeamsDeviceStore.forPath(tempDir);
        SshTeamsService service = new SshTeamsService(store);

        SshTeamsService.RegistrationResult result = service.register(
                baseUrl,
                "sshteam-cli",
                "signing",
                "mcp-test",
                1,
                15,
                true,
                false,
                true);

        assertEquals("authorized", result.status());
        assertTrue(service.isRegistered(baseUrl));

        var restarted = new SshTeamsService(SshTeamsDeviceStore.forPath(tempDir));
        assertEquals(baseUrl, restarted.registeredServer().orElseThrow());
        int revokeStatus = service.revokeDevice(baseUrl, false, "device-1");
        assertEquals(204, revokeStatus);
    }

    @Test
    void registerThenPollAuthorizesWithDeviceCode() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth2/device_authorization", ex -> json(ex, 200,
                "{\"device_code\":\"dev-2\",\"user_code\":\"WXYZ\",\"verification_uri\":\"http://127.0.0.1/verify\",\"verification_uri_complete\":\"http://127.0.0.1/verify?user_code=WXYZ\",\"expires_in\":120}"));
        server.createContext("/oauth2/token", ex -> json(ex, 200,
                "{\"access_token\":\"token-2\",\"refresh_token\":\"refresh-2\",\"expires_in\":3600}"));
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        SshTeamsDeviceStore store = SshTeamsDeviceStore.forPath(tempDir);
        SshTeamsService service = new SshTeamsService(store);

        SshTeamsService.RegistrationResult first = service.register(
                baseUrl,
                "sshteam-cli",
                "signing",
                "mcp-test",
                1,
                15,
                false,
                false,
                true);

        assertEquals("authorization_pending", first.status());
        assertEquals("WXYZ", first.userCode());
        assertEquals("dev-2", first.deviceCode());

        var enrollment = service.new Enrollment(first);
        assertEquals(first.verificationUri(), enrollment.verificationUri());
        var bridge = new BridgeTeamEnrollment();
        var response = bridge.start(enrollment);
        assertEquals(first.verificationUri(), response.get("verificationUri"));
        assertTrue(!response.toString().contains(first.deviceCode()));
        String id = response.get("registrationId");
        assertEquals("authorized", bridge.poll(id).get("status"));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () -> bridge.poll(id));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class, enrollment::poll);
        assertTrue(service.isRegistered(baseUrl));
    }

    private static void json(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("content-type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
