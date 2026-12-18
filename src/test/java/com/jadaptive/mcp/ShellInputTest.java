package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import java.io.*;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(15)
class ShellInputTest {
    static final String URL = "https://accounts.google.com/o/oauth2/auth?client_id=test&state=x";

    static class Channel implements ManagedShellProcess.Dedicated {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final PipedInputStream stdout = new PipedInputStream();
        final PipedInputStream stderr = new PipedInputStream();
        final PipedOutputStream echo;
        final PipedOutputStream errors;
        volatile boolean closed;
        Channel() throws IOException {
            echo = new PipedOutputStream(stdout);
            errors = new PipedOutputStream(stderr);
        }
        public InputStream stdout() { return stdout; }
        public InputStream stderr() { return stderr; }
        public OutputStream stdin() { return bytes; }
        public boolean isClosed() { return closed; }
        public int exitCode() { return 0; }
        public void close() {
            closed = true;
            try { echo.close(); } catch (IOException ignored) {}
            try { errors.close(); } catch (IOException ignored) {}
        }
    }

    static class EchoChannel extends Channel {
        final String secret;
        EchoChannel(String secret) throws IOException { this.secret = secret; }
        @Override public OutputStream stdin() {
            return new OutputStream() {
                @Override public void write(int value) {
                    bytes.write(value);
                }
                @Override public void write(byte[] value, int offset, int length) throws IOException {
                    bytes.write(value, offset, length);
                    byte[] out = ("stdout-left:" + secret + ":middle:" + secret + ":right")
                            .getBytes(StandardCharsets.UTF_8);
                    byte[] err = ("stderr-left:" + secret + ":done").getBytes(StandardCharsets.UTF_8);
                    for (int index = 0; index < Math.max(out.length, err.length); index++) {
                        if (index < out.length) echo.write(out[index]);
                        if (index < err.length) errors.write(err[index]);
                    }
                    echo.flush();
                    errors.flush();
                    try {
                        echo.close();
                    } finally {
                        errors.close();
                    }
                }
            };
        }
    }

    @Test void parsesSecureInputPoliciesAndOutputModesFailClosed() {
        String command = "read-token --account demo";
        assertEquals(ShellInput.InputPolicy.USER_APPROVED, ShellInput.inputPolicy(null, null));
        assertTrue(ShellInput.allowed(command, null, null));
        assertEquals(ShellInput.InputPolicy.RESTRICTED, ShellInput.inputPolicy(null, ""));
        assertFalse(ShellInput.allowed(command, null, ""));
        assertTrue(ShellInput.allowed(command, "restricted", command));
        assertTrue(ShellInput.allowed(ShellInput.GOOGLE, "restricted", ""));
        assertFalse(ShellInput.allowed(command, "disabled", command));
        assertFalse(ShellInput.allowed(command, "unknown", command));
        assertTrue(ShellInput.allowed(command, "user-approved", command + "\n" + "another"));
        assertFalse(ShellInput.allowed(command + "\nother", "user-approved", null));
        assertFalse(ShellInput.allowed(command + "\tspoofed", "user-approved", null));
        assertEquals(ShellInput.OutputPolicy.REDACT, ShellInput.outputPolicy(null));
        assertEquals(ShellInput.OutputPolicy.REDACT, ShellInput.outputPolicy("redact"));
        assertEquals(ShellInput.OutputPolicy.SUPPRESS, ShellInput.outputPolicy("suppress"));
        assertEquals(ShellInput.OutputPolicy.SUPPRESS, ShellInput.outputPolicy("strict"));
        assertEquals(ShellInput.OutputPolicy.SUPPRESS, ShellInput.outputPolicy("new-mode"));
    }

    @Test void approvalKeepsTheFullCommandAndFitsDescriptionRelays() {
        String command = ("tool --argument 'two  spaces' ").repeat(120) + "tail";
        var input = ShellInput.parse(Map.of("description", "x".repeat(512)), command, "");
        var requested = input.requestedBy("client\u202e" + "source".repeat(100));
        assertEquals(command, requested.prompt().command());
        assertFalse(requested.prompt().description().contains("\u202e"));
        assertTrue(requested.prompt().description().length() <= ShellInput.DESCRIPTION_LIMIT);
    }

    @Test void rejectsUnobservedOrMisleadingLinks() {
        for (String url : List.of(URL + "x", "https://accounts.google.com@evil.example/", "javascript:test")) {
            assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                    Map.of("links", List.of(Map.of("url", url))), ShellInput.GOOGLE, URL));
        }
        String misleading = ShellInput.GOOGLE + " && other";
        assertFalse(ShellInput.google(misleading));
        assertFalse(ShellInput.allowed(misleading, "restricted", ""));
        assertTrue(ShellInput.parse(Map.of(), misleading, URL).prompt().links().isEmpty());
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
                    assertTrue(page.body().contains(ShellInput.GOOGLE));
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

    @Test void redactsSplitAndRepeatedUnicodeEchoesIndependently() throws Exception {
        String secret = "t\uD83D\uDD10ken";
        var channel = new EchoChannel(secret);
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
            broker.setInteractionProvider(testProvider());
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                    process.specification(Map.of()), process);
            request.initial();
            var form = request.interactiveChallenge();
            assertTrue(request.answer(form.challengeId(), List.of(secret)));
            awaitDelivered(request);
            channel.close();
            process.await(3000);
            var view = process.view("p", 65_536);
            String output = view.get("output").toString();
            assertFalse(output.contains(secret));
            String marker = "[redacted]";
            String withoutMarkers = output.replace(marker, "");
            assertEquals(3, (output.length() - withoutMarkers.length()) / marker.length(), output);
            assertTrue(isSubsequence(withoutMarkers, "stdout-left::middle::right"), output);
            assertTrue(isSubsequence(withoutMarkers, "stderr-left::done"), output);
            assertEquals("exited", view.get("status"));
            assertEquals(0, view.get("exitCode"));
            assertEquals(true, view.get("inputDelivered"));
            assertEquals(false, view.get("outputSuppressed"));
            assertFalse(process.view("p", 65_536).toString().contains(secret));
            assertFalse(request.publicStatus().toString().contains(secret));
        } finally {
            channel.close();
        }
    }

    @Test void strictAndUnknownOutputModesSuppressPostSubmissionStreams() throws Exception {
        for (String mode : List.of("strict", "unknown")) {
            var channel = new EchoChannel("classified");
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
                broker.setInteractionProvider(testProvider());
                process.startDedicated(channel, "read-token", ShellInput.outputPolicy(mode));
                channel.echo.write("visible-before\n".getBytes(StandardCharsets.UTF_8));
                channel.echo.flush();
                String before = awaitOutput(process, "visible-before");
                var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                        process.specification(Map.of()), process);
                request.initial();
                assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of("classified")));
                awaitDelivered(request);
                channel.close();
                process.await(3000);
                var view = process.view("p", 65_536);
                assertEquals("visible-before\n", before + view.get("output"));
                assertEquals(true, view.get("outputSuppressed"));
            } finally {
                channel.close();
            }
        }
    }

    @Test void flushesIncompleteLiteralPrefixAtEof() throws Exception {
        String secret = "token-1234";
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
            broker.setInteractionProvider(testProvider());
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                    process.specification(Map.of()), process);
            request.initial();
            assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of(secret)));
            awaitDelivered(request);
            String partial = "safe:" + secret.substring(0, secret.length() - 2);
            channel.echo.write(partial.getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            channel.close();
            process.await(3000);
            assertEquals(partial, process.view("p", 65_536).get("output"));
        } finally {
            channel.close();
        }
    }

    @Test void rejectsOversizedOrControlInputWithoutWriting() throws Exception {
        for (String invalid : List.of("x".repeat(513), "line\nbreak", "line\u2028break")) {
            var channel = new EchoChannel("unused");
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
                broker.setInteractionProvider(testProvider());
                process.startDedicated(channel, "read-token");
                var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                        process.specification(Map.of()), process);
                request.initial();
                assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of(invalid)));
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while ("processing".equals(request.publicStatus().get("status"))
                        && System.nanoTime() < deadline) Thread.sleep(10);
                assertEquals("failed", request.publicStatus().get("status"));
                assertEquals(0, channel.bytes.size());
                assertFalse(process.active());
            } finally {
                channel.close();
            }
        }
    }

    private static InteractionProvider testProvider() {
        return new InteractionProvider() {
            public String name() { return "test"; }
            public AutoCloseable start(Requests requests) { return () -> {}; }
        };
    }

    private static void awaitDelivered(SshAuthenticationBroker.Request request) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        while ("processing".equals(request.publicStatus().get("status")) && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertEquals("delivered", request.publicStatus().get("status"));
    }

    private static String awaitOutput(ManagedShellProcess process, String expected) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        var accumulated = new StringBuilder();
        while (!accumulated.toString().contains(expected) && System.nanoTime() < deadline) {
            Object output = process.view("p", 8192).get("output");
            if (output != null) accumulated.append(output);
            Thread.sleep(10);
        }
        assertTrue(accumulated.toString().contains(expected), accumulated::toString);
        return accumulated.toString();
    }

    private static boolean isSubsequence(String actual, String expected) {
        int found = 0;
        for (int index = 0; index < actual.length() && found < expected.length(); index++) {
            if (actual.charAt(index) == expected.charAt(found)) found++;
        }
        return found == expected.length();
    }
}
