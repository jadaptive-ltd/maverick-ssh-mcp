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
    @Test void releasesProgressThatCannotStartTheSecret() throws Exception {
        var channel = new Channel();
        var process = new ManagedShellProcess("shell", "terminal", () -> {});
        String secret = "very-secret-token";
        try (var broker = broker()) {
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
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
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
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
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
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
            process.startDedicated(channel, "read-token", ShellInput.OutputPolicy.REDACT);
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

    private static final class Channel implements ManagedShellProcess.Dedicated {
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
}
