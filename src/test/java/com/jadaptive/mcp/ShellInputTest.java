package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import java.io.*;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(15)
class ShellInputTest {
    static final String URL = "https://accounts.google.com/o/oauth2/auth?client_id=test&state=x";

    static class Channel implements ManagedShellProcess.Dedicated {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final PipedInputStream stdout = new PipedInputStream();
        final PipedOutputStream echo;
        volatile boolean closed;
        Channel() throws IOException { echo = new PipedOutputStream(stdout); }
        public InputStream stdout() { return stdout; }
        public InputStream stderr() { return InputStream.nullInputStream(); }
        public OutputStream stdin() { return bytes; }
        public boolean isClosed() { return closed; }
        public int exitCode() { return 0; }
        public void close() {
            closed = true;
            try { echo.close(); } catch (IOException ignored) {}
        }
    }

    @Test void rejectsUnobservedOrMisleadingLinks() {
        for (String url : List.of(URL + "x", "https://accounts.google.com@evil.example/", "javascript:test")) {
            assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                    Map.of("links", List.of(Map.of("url", url))), ShellInput.GOOGLE, URL));
        }
        assertFalse(ShellInput.allowed(ShellInput.GOOGLE + " && other"));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(Map.of("eol", "bad"), ShellInput.GOOGLE, URL));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(Map.of("timeoutSeconds", 301), ShellInput.GOOGLE, URL));
    }

    @Test void cancellationAndTimeoutCloseTheChannelWithoutWriting() throws Exception {
        for (boolean timeout : List.of(false, true)) {
            var channel = new Channel();
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            try (var broker = new SshAuthenticationBroker(Duration.ofMillis(timeout ? 800 : 5000))) {
                broker.setInteractionProvider(new InteractionProvider() {
                    public String name() { return "test"; }
                    public AutoCloseable start(Requests requests) { return () -> {}; }
                });
                process.startDedicated(channel, ShellInput.GOOGLE);
                var request = broker.startInput("owner", "host", 22, "user", "fp",
                        ShellInput.parse(Map.of(), ShellInput.GOOGLE, URL), process);
                request.initial();
                var form = request.interactiveChallenge();
                if (!timeout) process.interrupt();
                while (!channel.closed) Thread.sleep(10);
                assertFalse(request.answer(form.challengeId(), List.of("late")));
                assertEquals(0, channel.bytes.size());
                assertFalse(process.active());
            } finally { channel.close(); }
        }
    }

    @Test void deliveryIsSingleUseAndNeverReturned() throws Exception {
        for (var eol : ShellInput.Eol.values()) {
            var channel = new Channel();
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
                var provider = new InteractionProvider() {
                    public String name() { return "test"; }
                    public AutoCloseable start(Requests requests) { return () -> {}; }
                };
                broker.setInteractionProvider(provider);
                process.startDedicated(channel, ShellInput.GOOGLE);
                channel.echo.write((URL + "\n").getBytes(StandardCharsets.UTF_8));
                channel.echo.flush();
                while (process.view("p", 4096).get("output").toString().isEmpty()) Thread.sleep(10);
                var spec = process.specification(Map.of("eol", eol.name()));
                var request = broker.startInput("session", "host", 22, "user", "fingerprint", spec, process);
                assertEquals("authentication_required", request.initial().get("status"));
                assertNull(broker.get(request.id, "other"));
                assertFalse(process.write("other", true));
                var form = request.interactiveChallenge();
                try (var browser = new LocalBrowserInteraction(broker.providerRequests());
                        var client = java.net.http.HttpClient.newHttpClient()) {
                    var uri = java.net.URI.create(browser.url(request.id));
                    var page = client.send(java.net.http.HttpRequest.newBuilder(uri).GET().build(),
                            java.net.http.HttpResponse.BodyHandlers.ofString());
                    assertEquals(200, page.statusCode());
                    assertTrue(page.body().contains("accounts.google.com"));
                    assertTrue(page.body().contains("noopener noreferrer"));
                    assertTrue(page.body().contains("client_id=test&amp;state=x"));
                }
                assertEquals(URL, form.input().links().getFirst().url());
                assertEquals(List.of(InteractionProvider.Retention.ONCE), form.retentionOptions());
                assertThrows(IllegalStateException.class, () -> process.reserveInput(request));
                assertFalse(request.answer(form.challengeId(), List.of("fixture"), true, true));
                assertTrue(request.answer(form.challengeId(), List.of("fixture")));
                assertFalse(request.answer(form.challengeId(), List.of("duplicate")));
                while ("processing".equals(request.publicStatus().get("status"))) Thread.sleep(10);
                assertEquals("delivered", request.publicStatus().get("status"));
                assertEquals("fixture" + eol.suffix, channel.bytes.toString(StandardCharsets.UTF_8));
                channel.echo.write("echo:fixture".getBytes(StandardCharsets.UTF_8));
                channel.close();
                process.await(1500);
                assertFalse(process.active());
                assertFalse(process.view("p", 4096).toString().contains("fixture"));
                assertFalse(request.publicStatus().toString().contains("fixture"));
            } finally { channel.close(); }
        }
    }
}
