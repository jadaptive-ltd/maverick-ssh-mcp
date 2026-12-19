package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class LocalBrowserInteractionTest {
    private static final class Requests implements InteractionProvider.Requests {
        final String id = UUID.randomUUID().toString();
        String challenge = "first";
        String method = "host-key-new";
        Instant expiry = Instant.now().plusSeconds(300);
        String accepted;

        public List<InteractionProvider.Challenge> pending() {
            return List.of(find(id).orElseThrow());
        }

        public synchronized Optional<InteractionProvider.Challenge> find(String requestId) {
            if (!id.equals(requestId)) return Optional.empty();
            return Optional.of(new InteractionProvider.Challenge(id, challenge, "authentication_required", method,
                    "<test-host>", 22, "dev", "SHA256:test", expiry,
                    List.of(new InteractionProvider.Field("field-0", "<prompt>", !method.startsWith("host-key-"))),
                    List.of(InteractionProvider.Retention.ONCE), false));
        }

        public synchronized boolean respond(String requestId, String challengeId, Map<String, String> values,
                InteractionProvider.Retention retention) {
            if (!id.equals(requestId) || !challenge.equals(challengeId)) return false;
            accepted = values.get("field-0");
            challenge = "second";
            method = "password";
            return true;
        }

        public boolean cancel(String requestId) {
            return false;
        }
    }

    @Test
    void onlyLocalOriginWithCurrentChallengeCanSubmit() throws Exception {
        var requests = new Requests();
        var client = HttpClient.newHttpClient();
        try (var browser = new LocalBrowserInteraction(requests)) {
            var uri = URI.create(browser.url(requests.id));
            var origin = "http://" + uri.getAuthority();
            assertEquals("127.0.0.1", uri.getHost());

            var page = get(client, uri);
            assertEquals(200, page.statusCode());
            assertEquals("no-store", page.headers().firstValue("Cache-Control").orElseThrow());
            assertTrue(page.body().contains("&lt;test-host&gt;"));
            assertTrue(page.body().contains("Trust and save"));
            assertTrue(page.body().contains("Reject"));

            var invalid = URI.create(browser.url(requests.id).replace(requests.id, UUID.randomUUID().toString()));
            assertEquals(404, get(client, invalid).statusCode());
            var body = "challenge=first&field-0=trust";
            assertEquals(403, post(client, uri, "http://example.test", body).statusCode());
            assertNull(requests.accepted);

            var response = post(client, uri, origin, body);
            assertEquals(303, response.statusCode());
            assertEquals(uri.getPath(), response.headers().firstValue("Location").orElseThrow());
            assertEquals("trust", requests.accepted);
            assertEquals(409, post(client, uri, origin, body).statusCode());
            assertTrue(get(client, uri).body().contains("<h1>Authentication required</h1>"));
            assertTrue(get(client, uri).body().contains("type=\"password\""));
            assertEquals(303, post(client, uri, origin, "challenge=second&field-0=test%2Bpassword").statusCode());
            assertEquals("test+password", requests.accepted);

            synchronized (requests) {
                requests.expiry = Instant.now().minusSeconds(1);
            }
            assertEquals(404, get(client, uri).statusCode());
        }
    }

    @Test
    void browserDetectionKeepsTerminalForRemoteOrHeadlessInstances() {
        assertTrue(LocalInteractionProvider.desktopBrowser(Map.of(), "Mac OS X", false));
        assertTrue(LocalInteractionProvider.desktopBrowser(Map.of(), "Windows 11", false));
        assertTrue(LocalInteractionProvider.desktopBrowser(Map.of("WAYLAND_DISPLAY", "wayland-0"), "Linux", false));
        assertFalse(LocalInteractionProvider.desktopBrowser(Map.of(), "Linux", false));
        assertFalse(LocalInteractionProvider.desktopBrowser(Map.of(), "Mac OS X", true));
        assertFalse(LocalInteractionProvider.desktopBrowser(Map.of("SSH_CONNECTION", "remote"), "Mac OS X", false));
        assertFalse(LocalInteractionProvider.desktopBrowser(Map.of("MAVERICK_AUTH_LOCAL_BROWSER", "false"),
                "Mac OS X", false));
    }

    private HttpResponse<String> get(HttpClient client, URI uri) throws IOException, InterruptedException {
        return client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(HttpClient client, URI uri, String origin, String form)
            throws IOException, InterruptedException {
        return client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).header("Origin", origin)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
