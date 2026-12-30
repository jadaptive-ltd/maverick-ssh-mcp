package com.jadaptive.mcp;

import com.sshtools.client.shell.ShellProcess;
import com.sshtools.client.SessionChannelNG;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Owns the only reader of a command's output and buffers it for MCP polling. */
final class ManagedShellProcess {
    private static final int OUTPUT_LIMIT = 65_536;
    private static final long RETENTION = TimeUnit.MINUTES.toNanos(5);
    final String shellHandle;
    final String terminal;
    private final Runnable release;
    private final StringBuilder output = new StringBuilder();
    private ShellProcess process;
    private volatile SshAuthenticationBroker.Request approval;
    private String state = "starting";
    private Integer exitCode;
    private long ended;
    private boolean truncated;
    interface ProcessStreams {
        java.io.InputStream stdout();
        java.io.InputStream stderr();
        java.io.OutputStream stdin();
        boolean isClosed();
        int exitCode();
        default Charset charset() { return StandardCharsets.UTF_8; }
        default boolean disconnected() { return false; }
        void close();
    }

    synchronized String command() {
        return command;
    }
    private ProcessStreams streams;
    private String command;
    private SshAuthenticationBroker.Request input;
    private boolean delivered;
    private boolean suppress;
    private ShellInput.OutputPolicy inputOutputPolicy;
    private StreamOutput stdoutFilter;
    private StreamOutput stderrFilter;
    private StreamOutput mergedFilter;
    private AutoCloseable secretEnvironment;

    private Runnable closeOnAbort;
    private boolean cancelling;

    // Capture the command when it starts. Never trust a later tool argument to identify it.
    void startCommand(ShellProcess value, String command, Runnable closeTerminal) throws IOException {
        startCommand(value, command, closeTerminal, java.util.List.of(), null);
    }

    void startCommand(ShellProcess value, String command, Runnable closeTerminal,
            java.util.Collection<String> secretValues, AutoCloseable environment) throws IOException {
        var shell = value.getShell();
        var charset = Charset.forName(shell.getCharacterEncoding());
        var stdin = value.getOutputStream();
        var stdout = new java.io.FilterInputStream(value.getInputStream()) {
            @Override public int read(byte[] b, int off, int len) throws IOException {
                int n = super.read(b, off, len);
                value.clearOutput();
                return n;
            }
        };
        synchronized (this) {
            if (ended != 0) return;
            process = value;
            closeOnAbort = closeTerminal;
            secretEnvironment = environment;
            startStreams(new ProcessStreams() {
                public java.io.InputStream stdout() { return stdout; }
                public java.io.InputStream stderr() { return java.io.InputStream.nullInputStream(); }
                public java.io.OutputStream stdin() { return stdin; }
                public boolean isClosed() { return !value.isActive() || shell.isClosed(); }
                public boolean disconnected() { return shell.isClosed(); }
                public int exitCode() { return value.getExitCode(); }
                public Charset charset() { return charset; }
                // The parent terminal is reusable after normal EOF.
                public void close() {}
            }, command, ShellInput.outputPolicy(), secretValues);
        }
    }

    synchronized boolean acceptsSecureInput() {
        return streams != null && ended == 0 && !cancelling && !streams.isClosed()
                && input == null && ShellInput.allowed(command);
    }

    void startStreams(ProcessStreams channel, String command) throws IOException {
        startStreams(channel, command, ShellInput.outputPolicy());
    }

    void startStreams(ProcessStreams channel, String command, ShellInput.OutputPolicy outputPolicy) {
        startStreams(channel, command, outputPolicy, java.util.List.of());
    }

    void startStreams(ProcessStreams channel, String command, ShellInput.OutputPolicy outputPolicy,
            java.util.Collection<String> secretValues) {
        final StreamOutput stdout;
        final StreamOutput stderr;
        synchronized (this) {
            if (ended != 0) throw new IllegalStateException("Process closed");
            streams = channel;
            this.command = command;
            inputOutputPolicy = outputPolicy;
            mergedFilter = new StreamOutput(outputPolicy, null);
            stdoutFilter = stdout = new StreamOutput(outputPolicy, mergedFilter);
            stderrFilter = stderr = new StreamOutput(outputPolicy, mergedFilter);
            for (String value : secretValues) {
                if (value == null || value.isEmpty()) throw new IllegalArgumentException("Invalid secret value");
                stdout.activate(value);
                stderr.activate(value);
                mergedFilter.activateRedaction(value);
            }
            if (!secretValues.isEmpty() && outputPolicy == ShellInput.OutputPolicy.SUPPRESS) suppress = true;
            state = "running";
        }
        var err = Thread.startVirtualThread(() -> drain(channel.stderr(), stderr, channel.charset()));
        Thread.startVirtualThread(() -> {
            try {
                drain(channel.stdout(), stdout, channel.charset());
                err.join();
                while (active() && !channel.isClosed()) Thread.sleep(20);
                finish("exited", channel.exitCode());
            } catch (Exception failure) {
                abort("failed");
            }
        });
    }

    private void drain(java.io.InputStream stream, StreamOutput filter, Charset charset) {
        try {
            var reader = new InputStreamReader(stream, charset);
            char[] data = new char[4096];
            for (int n; (n = reader.read(data)) != -1;) {
                synchronized (this) {
                    filter.append(data, n);
                }
            }
            synchronized (this) {
                filter.end();
            }
        } catch (IOException failure) { abort("failed"); }
    }

    synchronized ShellInput specification(Map<String,Object> args) {
        if (!acceptsSecureInput()) throw new IllegalStateException("No available secure input channel");
        return ShellInput.parse(args, command);
    }

    synchronized void reserveInput(SshAuthenticationBroker.Request request) {
        if (!acceptsSecureInput())
            throw new IllegalStateException("No available secure input channel");
        input = request;
    }

    synchronized void deliver(SshAuthenticationBroker.Request request, String value, ShellInput.Eol eol) throws IOException {
        if (ended != 0 || streams == null || streams.isClosed() || input != request || cancelling)
            throw new IOException("Input request no longer active");
        if (value.isEmpty() || value.codePointCount(0, value.length()) > 512
                || value.codePoints().anyMatch(cp -> Character.isISOControl(cp)
                    || Character.getType(cp) == Character.LINE_SEPARATOR
                    || Character.getType(cp) == Character.PARAGRAPH_SEPARATOR
                    || Character.getType(cp) == Character.SURROGATE))
            throw new IOException("Expected single-line input");
        if (!streams.charset().newEncoder().canEncode(value))
            throw new IOException("Input cannot be represented on this terminal");
        byte[] bytes = (value + eol.suffix).getBytes(streams.charset());
        try {
            display.inputDelivered();
            stdoutFilter.activate(value);
            stderrFilter.activate(value);
            mergedFilter.activate(value);
            suppress = inputOutputPolicy == ShellInput.OutputPolicy.SUPPRESS;
            var stdin = streams.stdin();
            if (streams.isClosed()) throw new IOException("Process exited before delivery");
            stdin.write(bytes);
            stdin.flush();
            delivered = true;
            input = null;
        } finally {
            java.util.Arrays.fill(bytes, (byte) 0);
        }
    }

    void cancelInput() { abort("cancelled"); }

    private void abort(String result) {
        Runnable close;
        synchronized (this) {
            if (ended != 0 || cancelling) return;
            cancelling = true;
            close = closeOnAbort;
        }
        // Never return a terminal still waiting for an answer to the caller.
        try {
            if (close != null) close.run();
        } finally {
            finish(result, null);
        }
    }


    ManagedShellProcess(String shellHandle, String terminal, Runnable release) {
        this.shellHandle = shellHandle;
        this.terminal = terminal;
        this.release = release;
    }

    void approval(SshAuthenticationBroker.Request value) {
        approval = value;
    }

    void start(ShellProcess value, String password, Runnable closeTerminal) {
        synchronized (this) {
            if (ended != 0) return;
            process = value;
            state = "running";
        }
        Thread.startVirtualThread(() -> {
            try {
                var reader = new InputStreamReader(value.getInputStream(),
                        Charset.forName(value.getShell().getCharacterEncoding()));
                char[] buffer = new char[4096];
                StringBuilder pending = password == null ? null : new StringBuilder();
                int count;
                while ((count = reader.read(buffer)) != -1) {
                    value.clearOutput();
                    if (pending == null) append(new String(buffer, 0, count));
                    else {
                        pending.append(buffer, 0, count);
                        redact(pending, password, false);
                    }
                }
                if (pending != null) redact(pending, password, true);
                finish("exited", value.getExitCode());
            } catch (Exception failure) {
                closeTerminal.run();
                finish("failed", null);
            }
        });
    }

    private void redact(StringBuilder pending, String password, boolean end) {
        int match;
        while ((match = pending.indexOf(password)) >= 0) {
            append(pending.substring(0, match) + "[redacted]");
            pending.delete(0, match + password.length());
        }
        int safe = end ? pending.length() : Math.max(0, pending.length() - password.length() + 1);
        append(pending.substring(0, safe));
        pending.delete(0, safe);
    }

    private final class StreamOutput {
        private final ShellInput.OutputPolicy policy;
        private final StreamOutput downstream;
        // Match exact relay input first, then mask each channel independently so
        // interleaved stderr cannot break up a credential on stdout.
        private final CredentialRedactor.Stream channel;
        private final StringBuilder pending = new StringBuilder();
        private final java.util.List<char[]> literals = new java.util.ArrayList<>();
        private boolean closed;

        private StreamOutput(ShellInput.OutputPolicy policy, StreamOutput downstream) {
            this.policy = policy;
            this.downstream = downstream;
            channel = downstream == null ? null : new CredentialRedactor.Stream(downstream::append);
        }

        private void activate(String value) {
            if (channel != null) channel.inputDelivered();
            activateRedaction(value);
        }

        private void activateRedaction(String value) {
            if (closed || policy != ShellInput.OutputPolicy.REDACT || value.isEmpty()) return;
            literals.add(value.toCharArray());
            if (value.contains("\n")) literals.add(value.replace("\n", "\r\n").toCharArray());
        }

        private void append(char[] data, int count) {
            if (suppress || closed || ended != 0) return;
            if (literals.isEmpty()) {
                channel.accept(new String(data, 0, count));
                return;
            }
            if (policy == ShellInput.OutputPolicy.SUPPRESS) return;
            pending.append(data, 0, count);
            flush(false);
        }

        private void end() {
            if (!literals.isEmpty() && policy == ShellInput.OutputPolicy.REDACT) flush(true);
            if (channel != null) channel.finish();
            clear();
        }

        private void append(String data) {
            if (suppress || closed || ended != 0) return;
            if (literals.isEmpty()) {
                ManagedShellProcess.this.append(data);
                return;
            }
            if (policy == ShellInput.OutputPolicy.SUPPRESS) return;
            pending.append(data);
            flush(false);
        }

        private void flush(boolean endOfStream) {
            int pos = 0;
            scan: while (pos < pending.length()) {
                int longest = 0;
                for (char[] literal : literals) {
                    int k = 0;
                    while (k < literal.length && pos + k < pending.length()
                            && literal[k] == pending.charAt(pos + k)) k++;
                    if (k == literal.length) longest = Math.max(longest, k);
                    else if (!endOfStream && pos + k == pending.length()) break scan;
                }
                if (longest == 0) {
                    pos++;
                    continue;
                }
                emit(pending.substring(0, pos));
                emitMarker("[redacted]");
                discard(pos + longest);
                pos = 0;
            }
            if (pos > 0) {
                emit(pending.substring(0, pos));
                discard(pos);
            }
        }

        private void emit(String data) {
            if (data.isEmpty()) return;
            if (downstream == null) ManagedShellProcess.this.append(data);
            else channel.accept(data);
        }

        private void emitMarker(String marker) {
            if (channel != null) channel.finish();
            if (downstream != null && !downstream.literals.isEmpty()
                    && downstream.policy == ShellInput.OutputPolicy.REDACT) {
                downstream.flush(true);
            }
            ManagedShellProcess.this.append(marker);
        }

        private void clear() {
            closed = true;
            for (var literal : literals) java.util.Arrays.fill(literal, '\0');
            literals.clear();
            discard(pending.length());
        }

        private void discard(int count) {
            for (int index = 0; index < count; index++) pending.setCharAt(index, '\0');
            pending.delete(0, count);
        }
    }

    private final CredentialRedactor.Stream display = new CredentialRedactor.Stream(this::buffer);

    private synchronized void append(String data) {
        if (ended == 0 && !suppress) display.accept(data);
    }

    private void buffer(String data) {
        if (ended != 0) return;
        if (suppress) return;
        if (data.length() > OUTPUT_LIMIT) {
            data = data.substring(data.length() - OUTPUT_LIMIT);
            truncated = true;
        }
        int overflow = output.length() + data.length() - OUTPUT_LIMIT;
        if (overflow > 0) {
            output.delete(0, overflow);
            truncated = true;
        }
        output.append(data);
    }

    synchronized void finish(String result, Integer code) {
        if (ended != 0) return;
        if (mergedFilter != null) mergedFilter.end();
        if ("exited".equals(result) && !suppress) display.finish();
        Runnable closeTerminal = closeOnAbort;
        closeOnAbort = null;
        boolean cleanupFailed = false;
        if (secretEnvironment != null && (cancelling || !"exited".equals(result))) {
            secretEnvironment = null;
            cleanupFailed = !cancelling;
        } else if (secretEnvironment != null) {
            try {
                secretEnvironment.close();
            } catch (Exception failure) {
                cleanupFailed = true;
            } finally {
                secretEnvironment = null;
            }
        }
        if (cleanupFailed) {
            result = "failed";
            code = null;

        }
        state = result;
        exitCode = code;
        ended = System.nanoTime();
        if (cleanupFailed && closeTerminal != null) closeTerminal.run();
        process = null;
        if (streams != null) {
            var channel = streams;
            streams = null;
            var pending = input;
            input = null;
            if (stdoutFilter != null) stdoutFilter.clear();
            if (stderrFilter != null) stderrFilter.clear();
            stdoutFilter = null;
            stderrFilter = null;
            mergedFilter = null;
            // Capture evidence before releasing the channel. A bare EOF is ambiguous.
            var reason = SshAuthenticationBroker.InputEnd.UNKNOWN;
            if (pending != null) {
                if (channel.disconnected()) reason = SshAuthenticationBroker.InputEnd.CONNECTION;
                else if ("exited".equals(result) && code != null && code != SessionChannelNG.EXITCODE_NOT_RECEIVED)
                    reason = SshAuthenticationBroker.InputEnd.PROCESS;
            }
            var interruption = reason;
            Thread.startVirtualThread(() -> {
                if (pending != null) pending.interrupted(interruption);
                channel.close();
            });
        }
        release.run();
        notifyAll();
    }

    void cancelApproval() {
        var request = approval;
        if (request != null) request.fail("cancelled");
    }

    synchronized boolean expired() {
        return ended != 0 && System.nanoTime() - ended >= RETENTION;
    }

    synchronized boolean active() {
        return ended == 0;
    }

    synchronized void await(int timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (ended == 0 && deadline > System.nanoTime()) {
            TimeUnit.NANOSECONDS.timedWait(this, Math.max(1, deadline - System.nanoTime()));
        }
    }

    Map<String, Object> view(String handle, int maxChars) {
        var request = approval;
        // Query the broker outside the process monitor. Cancellation may take the locks in reverse order.
        Map<String, Object> auth = request == null ? Map.of() : request.snapshot();
        synchronized (this) {
            var result = new LinkedHashMap<String, Object>();
            result.put("processHandle", handle);
            result.put("shellHandle", shellHandle);
            Object authState = auth.get("status");
            String status = state;
            if ("starting".equals(state) && ("pending_approval".equals(authState)
                    || "processing".equals(authState))) {
                status = authState.toString();
                result.putAll(auth);
            }
            result.put("status", status);
            result.put("active", ended == 0);
            if (command != null) {
                result.put("inputDelivered", delivered);
                result.put("outputSuppressed", suppress);
            }
            if (exitCode != null) {
                result.put("exitCode", exitCode);
                result.put("succeeded", exitCode == 0);
            }
            if (maxChars > 0) {
                int count = Math.min(maxChars, output.length());
                if (count > 0 && count < output.length() && Character.isHighSurrogate(output.charAt(count - 1))) count--;
                result.put("output", output.substring(0, count));
                output.delete(0, count);
            }
            result.put("outputDrained", ended != 0 && output.isEmpty());
            result.put("outputTruncated", truncated);
            return result;
        }
    }

    synchronized boolean interrupt() {
        if (secretEnvironment != null) {
            abort("cancelled");
            return true;
        }
        if (input != null) cancelling = true;
        if (streams != null && process == null) {
            finish("cancelled", null);
            return true;
        }
        if (process == null || !process.isActive()) return false;
        try {
            var out = process.getOutputStream();
            out.write(3);
            out.flush();
            return true;
        } catch (IOException failure) {
            return false;
        }
    }

    synchronized boolean write(String input, boolean newline) throws IOException {
        if (this.input != null || cancelling || process == null || !process.isActive()) return false;
        var shell = process.getShell();
        var out = process.getOutputStream();
        out.write((input + (newline ? shell.getNewline() : ""))
                .getBytes(Charset.forName(shell.getCharacterEncoding())));
        out.flush();
        return true;
    }
}
