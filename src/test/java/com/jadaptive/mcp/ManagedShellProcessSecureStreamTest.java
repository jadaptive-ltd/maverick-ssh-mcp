package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(15)
class ManagedShellProcessSecureStreamTest {
    @Test void filtersAcrossReadsAndIndependentChannelsBeforePolling() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try {
            process.startStreams(channel, "fixture", ShellInput.OutputPolicy.REDACT);
            channel.echo.write("DB_PASS".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            channel.errors.write("Authorization: Bearer fixtureError\n".getBytes(StandardCharsets.UTF_8));
            channel.errors.flush();
            String first = awaitOutput(process);
            assertTrue(first.contains("Authorization: [redacted]"));
            assertFalse(first.contains("fixtureError"));
            channel.echo.write("WORD=fixtureValue\nOK".getBytes(StandardCharsets.UTF_8));
            channel.close();
            process.await(3000);
            var visible = new StringBuilder();
            for (int i = 0; i < 50; i++) {
                var view = process.view("p", 2);
                visible.append(view.get("output"));
                if (Boolean.TRUE.equals(view.get("outputDrained"))) break;
            }


            assertTrue(visible.toString().contains("DB_PASSWORD=[redacted]\nOK"));
            assertFalse(visible.toString().contains("fixtureValue"));
        } finally {
            channel.close();
        }
    }

    @Test void releasesProgressThatCannotStartTheSecret() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        String secret = "very-secret-token";
        try (var broker = broker()) {
            process.startStreams(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            deliver(broker, process, secret);

            channel.echo.write("progress immediately visible\n".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();

            assertTrue(awaitOutput(process).contains("progress immediately visible\n"));
        } finally {
            channel.close();
        }
    }

    @Test void mergedFilterRedactsSecretSplitAcrossStreams() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        String secret = "abcdefghij";
        try (var broker = broker()) {
            process.startStreams(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            deliver(broker, process, secret);

            channel.echo.write("abcde".getBytes(StandardCharsets.UTF_8));
            channel.errors.write("fghij".getBytes(StandardCharsets.UTF_8));
            channel.closeStdout();
            assertTrue(channel.stdout.eof.await(3, TimeUnit.SECONDS));
            Thread.sleep(25);
            channel.closeStderr();
            process.await(3000);

            String output = process.view("process", 65_536).get("output").toString();
            assertEquals("[redacted]", output);
            assertFalse(output.contains(secret));
        } finally {
            channel.close();
        }
    }

    @Test void insertedRedactionMarkerIsNotFilteredAgain() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try (var broker = broker()) {
            process.startStreams(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            deliver(broker, process, "redacted");

            channel.echo.write("redacted".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            channel.close();
            process.await(3000);

            String output = process.view("process", 65_536).get("output").toString();
            assertEquals("[redacted]", output);
        } finally {
            channel.close();
        }
    }

    @Test void mergedFilterFlushesPartialSecretAtSafeEof() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        String secret = "abcdefghij";
        try (var broker = broker()) {
            process.startStreams(channel, "read-token", ShellInput.OutputPolicy.REDACT);
            deliver(broker, process, secret);

            channel.echo.write("abc".getBytes(StandardCharsets.UTF_8));
            channel.echo.flush();
            channel.closeStdout();
            assertTrue(channel.stdout.eof.await(3, TimeUnit.SECONDS));
            Thread.sleep(25);
            channel.closeStderr();
            process.await(3000);

            String output = process.view("process", 65_536).get("output").toString();
            assertEquals("abc", output);
        } finally {
            channel.close();
        }
    }

    private static SshAuthenticationBroker broker() {
        var broker = new SshAuthenticationBroker(Duration.ofSeconds(10));
        broker.setInteractionProvider(new InteractionProvider() {
            public String name() { return "test"; }
            public AutoCloseable start(Requests requests) { return () -> {}; }
        });
        return broker;
    }

    @Test void relayOnExistingShellSupportsTwoPromptsAndPreservesState() throws Exception {
        try (var session = new Session(); var broker = broker()) {
            var process = session.start("export RELAY_TEST=kept; printf 'First?'; read x; printf 'Second?'; read y; printf '%s:%s' \"$x\" \"$y\"; unset x y");
            until(process, "First?");
            deliver(broker, process, "first-private");
            until(process, "Second?");
            deliver(broker, process, "next-private");
            process.await(3000);
            var view = process.view("p", 8192);
            assertEquals(0, view.get("exitCode"));
            assertTrue(view.get("output").toString().contains("[redacted]:[redacted]"));
            assertFalse(view.toString().contains("private"));
            assertFalse(process.acceptsSecureInput());
            var second = session.start("echo $RELAY_TEST");
            second.await(3000);
            assertTrue(second.view("p", 8192).get("output").toString().contains("kept"));
        }
    }

    @Test void processExitInvalidatesOutstandingRequestBeforeTerminalReuse() throws Exception {
        try (var session = new Session(); var broker = broker()) {
            var process = session.start("printf 'Waiting'; sleep 1");
            until(process, "Waiting");
            var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                    process.specification(Map.of()), process);
            assertEquals("authentication_required", AuthenticationWait.ready(request).get("status"));
            String challenge = request.interactiveChallenge().challengeId();
            assertFalse(process.write("competing", true));
            assertFalse(process.acceptsSecureInput());
            process.await(3000);
            assertFalse(process.active());
            var next = session.start("printf 'New?'; read x; echo \"$x\"");
            until(next, "New?");
            assertThrows(IOException.class, () -> process.deliver(request, "late", ShellInput.Eol.LF));
            assertFalse(request.answer(challenge, List.of("late")));
            assertTrue(next.write("ordinary", true));
            next.await(3000);
            assertTrue(next.view("p", 8192).get("output").toString().contains("ordinary"));
        }
    }

    @Test void laterReadMasksWholeConnectionWithoutAnActiveInputRequest() throws Exception {
        try (var session = new Session(); var broker = broker()) {
            var input = session.start("printf 'Prompt?'; read uri");
            until(input, "Prompt?");
            deliver(broker, input, "mongodb+srv://fixture:example@db.example/private?retryWrites=true");
            input.await(5000);
            assertFalse(input.acceptsSecureInput());
            var read = session.start("printf 'MONGO_URI=%s\\n' \"$uri\"; unset uri");
            read.await(5000);
            var output = read.view("p", 8192).get("output").toString();
            assertTrue(output.contains("MONGO_URI=[redacted]"));
            assertFalse(output.contains("fixture") || output.contains("db.example") || output.contains("mongodb"));
        }
    }

    @Test void terminalEchoAndCommandEchoAreBothRedacted() throws Exception {
        try (var session = new Session(true); var broker = broker()) {
            var process = session.start("stty echo; printf 'Prompt?'; read answer; echo \"$answer\"; unset answer");
            until(process, "Prompt?");
            deliver(broker, process, "temporary-value");
            process.await(5000);
            var result = process.view("p", 8192);
            assertEquals(0, result.get("exitCode"));
            String output = result.get("output").toString();
            assertFalse(output.contains("temporary-value"));
            assertTrue(output.indexOf("[redacted]") >= 0 && output.indexOf("[redacted]") < output.lastIndexOf("[redacted]"));
        }
    }

    @Test void rejectionStopsWaitingProcess() throws Exception {
        try (var session = new Session(); var broker = broker()) {
            var process = session.start("printf 'Waiting'; read x");
            until(process, "Waiting");
            var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                    process.specification(Map.of()), process);
            AuthenticationWait.ready(request);
            request.fail("cancelled");
            process.await(3000);
            assertFalse(process.active());
            assertFalse(process.acceptsSecureInput());
            assertTrue(session.terminal.waitFor(3, TimeUnit.SECONDS));
        }
    }

    private static void until(ManagedShellProcess process, String prompt) throws Exception {
        var text = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            text.append(process.view("p", 8192).get("output"));
            if (text.indexOf(prompt) >= 0) return;
            Thread.sleep(10);
        }
        fail("Missing prompt " + prompt);
    }

    private static class Session implements AutoCloseable {
        final Process terminal;
        final com.sshtools.client.shell.ExpectShell shell;
        Session() throws Exception { this(false); }
        Session(boolean pty) throws Exception {
            org.junit.jupiter.api.Assumptions.assumeTrue(java.nio.file.Files.isExecutable(java.nio.file.Path.of("/bin/sh")));
            var builder = new ProcessBuilder("/bin/sh");
            if (pty) {
                org.junit.jupiter.api.Assumptions.assumeTrue(java.nio.file.Files.isExecutable(java.nio.file.Path.of("/usr/bin/script")));
                builder = System.getProperty("os.name").startsWith("Mac")
                        ? new ProcessBuilder("/usr/bin/script", "-q", "/dev/null", "/bin/sh", "-i")
                        : new ProcessBuilder("/usr/bin/script", "-qec", "/bin/sh -i", "/dev/null");
            }
            terminal = builder.redirectErrorStream(true).start();
            shell = com.sshtools.client.shell.ExpectShell.ExpectShellBuilder.create()
                    .withOS(com.sshtools.client.shell.ExpectShell.OS.LINUX)
                    .withInput(terminal.getInputStream())
                    .withOutput(new java.io.FilterOutputStream(terminal.getOutputStream()) {
                        @Override public void write(int b) throws IOException { out.write(b == '\r' ? '\n' : b); }
                    }).withoutDetectSettings().build();
        }
        ManagedShellProcess start(String command) throws Exception {
            var process = new ManagedShellProcess("shell", "terminal", () -> {});
            process.startCommand(shell.executeCommand(command, false, false), command, this::close);
            terminal.getOutputStream().flush();
            return process;
        }
        public void close() { terminal.destroyForcibly(); }
    }

    private static void deliver(SshAuthenticationBroker broker, ManagedShellProcess process, String secret)
            throws Exception {
        var specification = process.specification(Map.of());
        var request = broker.startInput("session", "host", 22, "user", "fingerprint",
                specification, process);
        assertEquals("authentication_required", AuthenticationWait.ready(request).get("status"));
        assertEquals("shell_process_input_complete", request.snapshot().get("pollTool"));
        assertEquals("awaiting_input", request.snapshot().get("status"));
        try (var registry = new HandleRegistry()) {
            for (var tool : List.of("ssh_connect_complete", "ssh_operation_status"))
                assertTrue(McpToolset.operationResult(broker, "session", tool,
                        Map.of("operationId", request.id)).isError());
        }
        assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of(secret)));
        assertEquals("delivered", AuthenticationWait.ready(request).get("status"));
        assertEquals(true, request.snapshot().get("delivered"));
        assertEquals("completed", request.snapshot().get("status"));
        assertTrue(!request.snapshot().containsKey("result"));
    }

    private static String awaitOutput(ManagedShellProcess process) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
        var accumulated = new StringBuilder();
        while (System.nanoTime() < deadline) {
            Object output = process.view("process", 8192).get("output");
            if (output != null) accumulated.append(output);
            if (accumulated.toString().contains("progress immediately visible\n")) return accumulated.toString();
            Thread.sleep(10);
        }
        return accumulated.toString();
    }

    private static final class Channel implements ManagedShellProcess.ProcessStreams {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final EofInputStream stdout = new EofInputStream();
        final EofInputStream stderr = new EofInputStream();
        final PipedOutputStream echo = new PipedOutputStream(stdout);
        final PipedOutputStream errors = new PipedOutputStream(stderr);
        boolean stdoutClosed;
        boolean stderrClosed;

        Channel() throws IOException {}

        public InputStream stdout() { return stdout; }
        public InputStream stderr() { return stderr; }
        public OutputStream stdin() { return bytes; }
        public synchronized boolean isClosed() { return stdoutClosed && stderrClosed; }
        public int exitCode() { return 0; }

        public synchronized void closeStdout() throws IOException {
            if (stdoutClosed) return;
            stdoutClosed = true;
            echo.close();
        }

        public synchronized void closeStderr() throws IOException {
            if (stderrClosed) return;
            stderrClosed = true;
            errors.close();
        }

        public void close() {
            try { closeStdout(); } catch (IOException ignored) {}
            try { closeStderr(); } catch (IOException ignored) {}
        }
    }

    private static final class EofInputStream extends PipedInputStream {
        final CountDownLatch eof = new CountDownLatch(1);

        @Override public synchronized int read(byte[] buffer, int offset, int length) throws IOException {
            int count = super.read(buffer, offset, length);
            if (count == -1) eof.countDown();
            return count;
        }
    }
    @Test void redactsEnvironmentSecretsBeforeTheFirstOutputRead() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        try {
            process.startStreams(channel, "fixture", ShellInput.OutputPolicy.REDACT,
                    List.of("environment-private-value"));
            channel.echo.write("TOKEN=environment-private-value\n"
                    .getBytes(StandardCharsets.UTF_8));
            channel.close();
            process.await(3000);
            String output = process.view("process", 65_536).get("output").toString();
            assertEquals("TOKEN=[redacted]\n", output);
            assertFalse(output.contains("environment-private-value"));
        } finally {
            channel.close();
        }
    }
}
