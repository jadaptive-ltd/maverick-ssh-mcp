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
    static final String URL = "https://auth.example.test/oauth2/auth?client_id=test&state=x";
    static final String COMMAND = "read-token --account demo";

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
        assertFalse(ShellInput.allowed("implicit-special-command", "restricted", ""));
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
        var input = ShellInput.parse(Map.of("description", "x".repeat(512)), command, null);
        var requested = input.requestedBy("client\u202e" + "source".repeat(100));
        assertEquals(command, requested.prompt().command());
        assertFalse(requested.prompt().description().contains("\u202e"));
        assertTrue(requested.prompt().description().length() <= ShellInput.DESCRIPTION_LIMIT);
    }

    @Test void acceptsDisplayFieldsAndRejectsAmbiguousOrMalformedFields() {
        var input = ShellInput.parse(Map.of("displayFields", List.of(
                Map.of("type", "text", "value", "First"),
                Map.of("type", "link", "label", "Sign in", "url", URL),
                Map.of("type", "text", "value", "Second"))), COMMAND, null);
        assertEquals("First\nSecond", input.prompt().description());
        assertEquals(URL, input.prompt().links().getFirst().url());
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(Map.of(
                "displayFields", List.of(Map.of("type", "text", "value", "x")),
                "description", "ambiguous"), COMMAND, null));
        for (Object field : List.of(
                Map.of("type", "text", "value", "x", "extra", "bad"),
                Map.of("type", "link", "label", "x"),
                Map.of("type", "unknown", "value", "x"))) {
            assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                    Map.of("displayFields", List.of(field)), COMMAND, null));
        }
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", List.of()), COMMAND, null));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", java.util.Collections.nCopies(9,
                        Map.of("type", "text", "value", "x"))), COMMAND, null));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", List.of(
                        Map.of("type", "text", "value", "x".repeat(300)),
                        Map.of("type", "text", "value", "y".repeat(300)))), COMMAND, null));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", List.of(Map.of("type", "text", "value", "x\nspoof"))),
                COMMAND, null));
    }

    @Test void rejectsUnsafeOrDisallowedLinks() {
        for (String url : List.of("https://auth.example.test@evil.example/", "javascript:test",
                "https://example.com:8443/path", "https://example.com/path#section",
                "https://example.com?query", "https://0x7f000001/", "HTTPS://example.com/",
                "https://127.0.0.1/path", "https://[::1]/", "https://example.com/line\nbreak")) {
            assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                    Map.of("links", List.of(Map.of("label", "Open", "url", url))), COMMAND, null));
        }
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", List.of(Map.of("type", "link", "label", "Open", "url", URL))),
                COMMAND, ""));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("displayFields", List.of(Map.of("type", "link", "label", "Open", "url", URL))),
                COMMAND, "example.com"));
        assertEquals(URL, ShellInput.parse(Map.of("links", List.of(
                Map.of("label", "Open", "url", URL))), COMMAND, "auth.example.test\n")
                .prompt().links().getFirst().url());
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(Map.of("eol", "bad"), COMMAND, null));
        assertThrows(IllegalArgumentException.class, () -> ShellInput.parse(
                Map.of("timeoutSeconds", 301), COMMAND, null));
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
                process.startDedicated(channel, COMMAND);
                var request = broker.startInput("owner", "host", 22, "user", "fp",
                        ShellInput.parse(Map.of(), COMMAND), process);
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

    @Test void auditsInputRequestAndTerminalOutcomeOnceWithoutPolling() throws Exception {
        for (String outcome : List.of("delivered", "cancelled", "expired", "write-failed",
                "connection", "process", "unknown", "relay-expiry", "relay-rejection")) {
            var events = new java.util.concurrent.CopyOnWriteArrayList<SshToolAudit>();
            var audit = new McpToolset.ShellInputAudit(events::add,
                    "audit-client", "192.0.2.10", "Bridge", "user@example.test:22");
            var channel = new Channel() {
                public boolean disconnected() { return outcome.equals("connection"); }
            };
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            try (var broker = new SshAuthenticationBroker(
                    outcome.equals("expired") ? Duration.ofMillis(500) : Duration.ofSeconds(2))) {
                broker.setInteractionProvider(testProvider());
                process.startDedicated(channel, COMMAND);
                var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                        process.specification(Map.of()), process, audit);
                assertEquals(List.of("shell_input_requested"), events.stream().map(SshToolAudit::event).toList());
                assertEquals("Success", events.getFirst().status());

                request.initial();
                for (int poll = 0; poll < 3; poll++) request.publicStatus();
                assertEquals(1, events.size());
                var challenge = request.interactiveChallenge();
                if (outcome.equals("cancelled")) {
                    assertTrue(broker.providerRequests().cancel(request.id));
                } else if (outcome.startsWith("relay-")) {
                    assertTrue(broker.providerRequests().terminate(request.id, outcome.equals("relay-expiry")));
                } else if (List.of("connection", "process", "unknown").contains(outcome)) {
                    process.finish("exited", outcome.equals("process") ? 0 : Integer.MIN_VALUE);
                } else if (!outcome.equals("expired")) {
                    assertTrue(request.answer(challenge.challengeId(),
                            List.of(outcome.equals("write-failed") ? "x".repeat(513) : "fixture-token")));
                }
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (events.size() < 2 && System.nanoTime() < deadline) Thread.sleep(10);
                request.fail("expired");
                assertEquals(2, events.size());
                var received = events.get(1);
                assertEquals(switch (outcome) {
                    case "delivered" -> "shell_input_received";
                    case "cancelled" -> "shell_input_cancelled";
                    case "expired", "relay-expiry" -> "shell_input_expired";
                    case "connection" -> "connection_interrupted";
                    case "process" -> "process_interrupted";
                    case "unknown" -> "shell_input_interrupted";
                    default -> "shell_input_failed";
                }, received.event(), outcome);
                assertEquals(List.of("delivered", "cancelled").contains(outcome) ? "Success" : "Failed", received.status());
                assertEquals(outcome.equals("delivered") ? "fixture-token\n"
                                : "", channel.bytes.toString(StandardCharsets.UTF_8));
                assertTrue(events.stream().allMatch(event -> event.source().equals("audit-client")
                        && event.sourceIp().equals("192.0.2.10") && event.transport().equals("Bridge")
                        && event.target().equals("user@example.test:22") && event.context().isEmpty()
                        && event.exitCode() == null));
                assertFalse(events.toString().contains("fixture-token"));
                assertFalse(events.toString().contains(COMMAND));
            } finally {
                channel.close();
            }
        }
    }

    @Test void mockInteractiveScriptRemainsReadableThroughRequestAndDelivery() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try (var broker = new SshAuthenticationBroker(Duration.ofSeconds(20))) {
            broker.setInteractionProvider(testProvider());
            process.startDedicated(channel, "mock-input-script");
            channel.echo.write("Enter access token: ".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            assertEquals("Enter access token: ", awaitOutput(process, "access token"));

            var specification = process.specification(Map.of("displayFields", List.of(
                    Map.of("type", "text", "value", "Enter a token for the mock script"),
                    Map.of("type", "link", "label", "Token help", "url", "https://help.example.test/token"))));
            var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                    specification, process);
            assertEquals("authentication_required", request.initial().get("status"));
            assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of("fixture-token")));
            awaitDelivered(request);

            channel.echo.write("accepted\n".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            channel.close();
            process.await(3000);
            assertEquals("accepted\n", process.view("p", 4096).get("output"));
            assertEquals("exited", process.view("p", 0).get("status"));
            assertEquals("fixture-token\n", channel.bytes.toString(StandardCharsets.UTF_8));
            assertEquals(List.of("Enter a token for the mock script"),
                    specification.prompt().description().lines().toList());
        } finally {
            channel.close();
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
                process.startDedicated(channel, COMMAND);
                channel.echo.write((URL + "\n").getBytes(StandardCharsets.UTF_8));
                channel.echo.flush();
                while (process.view("p", 4096).get("output").toString().isEmpty()) Thread.sleep(10);
                var spec = process.specification(Map.of("eol", eol.name(), "links",
                        List.of(Map.of("label", "Authenticate", "url", URL))));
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
                    assertTrue(page.body().contains("auth.example.test"));
                    assertTrue(page.body().contains("noopener noreferrer"));
                    assertTrue(page.body().contains(COMMAND));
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
