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
    interface Dedicated {
        java.io.InputStream stdout();
        java.io.InputStream stderr();
        java.io.OutputStream stdin();
        boolean isClosed();
        int exitCode();
        default boolean disconnected() { return false; }
        void close();
    }
    private Dedicated dedicated;
    private String command;
    private SshAuthenticationBroker.Request input;
    private boolean delivered;
    private boolean suppress;
    private ShellInput.OutputPolicy inputOutputPolicy;
    private StreamOutput stdoutFilter;
    private StreamOutput stderrFilter;
    private StreamOutput mergedFilter;

    // A dedicated exec channel has no parent command interpreter to receive late stdin.
    void startDedicated(SessionChannelNG channel, String command, java.util.function.BooleanSupplier connected) throws IOException {
        startDedicated(new Dedicated() {
            public java.io.InputStream stdout() { return channel.getInputStream(); }
            public java.io.InputStream stderr() { return channel.getStderrStream(); }
            public java.io.OutputStream stdin() { return channel.getOutputStream(); }
            public boolean isClosed() { return channel.isClosed(); }
            public int exitCode() { return channel.getExitCode(); }
            public boolean disconnected() { return !connected.getAsBoolean(); }
            public void close() { channel.close(); }
        }, command);
    }

    synchronized boolean acceptsSecureInput() {
        return dedicated != null && ended == 0 && !dedicated.isClosed() && !delivered && input == null;
    }

    void startDedicated(Dedicated channel, String command) throws IOException {
        startDedicated(channel, command, ShellInput.outputPolicy());
    }

    void startDedicated(Dedicated channel, String command, ShellInput.OutputPolicy outputPolicy) {
        final StreamOutput stdout;
        final StreamOutput stderr;
        synchronized (this) {
            if (ended != 0) throw new IllegalStateException("Process closed");
            dedicated = channel;
            this.command = command;
            inputOutputPolicy = outputPolicy;
            mergedFilter = new StreamOutput(outputPolicy, null);
            stdoutFilter = stdout = new StreamOutput(outputPolicy, mergedFilter);
            stderrFilter = stderr = new StreamOutput(outputPolicy, mergedFilter);
            state = "running";
        }
        var err = Thread.startVirtualThread(() -> drain(channel.stderr(), stderr));
        Thread.startVirtualThread(() -> {
            try {
                drain(channel.stdout(), stdout);
                err.join();
                while (active() && !channel.isClosed()) Thread.sleep(20);
                finish("exited", channel.exitCode());
            } catch (Exception failure) {
                finish("failed", null);
            }
        });
    }

    private void drain(java.io.InputStream stream, StreamOutput filter) {
        try {
            var reader = new InputStreamReader(stream, StandardCharsets.UTF_8);
            char[] data = new char[4096];
            for (int n; (n = reader.read(data)) != -1;) {
                synchronized (this) {
                    filter.append(data, n);
                }
            }
            synchronized (this) {
                filter.end();
            }
        } catch (IOException failure) { finish("failed", null); }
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
        if (ended != 0 || dedicated == null || dedicated.isClosed() || input != request || delivered)
            throw new IOException("Input request no longer active");
        if (value.isEmpty() || value.codePointCount(0, value.length()) > 512
                || value.codePoints().anyMatch(cp -> Character.isISOControl(cp)
                    || Character.getType(cp) == Character.LINE_SEPARATOR
                    || Character.getType(cp) == Character.PARAGRAPH_SEPARATOR
                    || Character.getType(cp) == Character.SURROGATE))
            throw new IOException("Expected single-line input");
        byte[] bytes = (value + eol.suffix).getBytes(StandardCharsets.UTF_8);
        try {
            stdoutFilter.activate(value);
            stderrFilter.activate(value);
            mergedFilter.activate(value);
            suppress = inputOutputPolicy == ShellInput.OutputPolicy.SUPPRESS;
            var stdin = dedicated.stdin();
            stdin.write(bytes);
            stdin.flush();
            delivered = true;
            input = null;
        } finally {
            java.util.Arrays.fill(bytes, (byte) 0);
        }
    }

    void cancelInput() { finish("cancelled", null); }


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
        private final StringBuilder pending = new StringBuilder();
        private char[] literal;

        private StreamOutput(ShellInput.OutputPolicy policy, StreamOutput downstream) {
            this.policy = policy;
            this.downstream = downstream;
        }

        private void activate(String value) {
            literal = value.toCharArray();
        }

        private void append(char[] data, int count) {
            if (literal == null) {
                ManagedShellProcess.this.append(new String(data, 0, count));
                return;
            }
            if (policy == ShellInput.OutputPolicy.SUPPRESS) return;
            pending.append(data, 0, count);
            flush(false);
        }

        private void end() {
            if (literal != null && policy == ShellInput.OutputPolicy.REDACT) flush(true);
            clear();
        }

        private void append(String data) {
            if (literal == null) {
                ManagedShellProcess.this.append(data);
                return;
            }
            if (policy == ShellInput.OutputPolicy.SUPPRESS) return;
            pending.append(data);
            flush(false);
        }

        private void flush(boolean endOfStream) {
            int match;
            while ((match = matchIndex()) >= 0) {
                emit(pending.substring(0, match));
                emitMarker("[redacted]");
                discard(match + literal.length);
            }
            int safe = endOfStream ? pending.length() : pending.length() - prefixSuffixLength();
            if (safe > 0) {
                emit(pending.substring(0, safe));
                discard(safe);
            }
        }

        private int prefixSuffixLength() {
            int length = Math.min(pending.length(), literal.length - 1);
            for (; length > 0; length--) {
                int index = 0;
                while (index < length && pending.charAt(pending.length() - length + index) == literal[index]) index++;
                if (index == length) return length;
            }
            return 0;
        }

        private void emit(String data) {
            if (data.isEmpty()) return;
            if (downstream == null) ManagedShellProcess.this.append(data);
            else downstream.append(data);
        }

        private void emitMarker(String marker) {
            if (downstream != null && downstream.literal != null
                    && downstream.policy == ShellInput.OutputPolicy.REDACT) {
                downstream.flush(true);
            }
            ManagedShellProcess.this.append(marker);
        }

        private int matchIndex() {
            if (literal.length == 0 || pending.length() < literal.length) return -1;
            for (int start = 0; start <= pending.length() - literal.length; start++) {
                int offset = 0;
                while (offset < literal.length && pending.charAt(start + offset) == literal[offset]) offset++;
                if (offset == literal.length) return start;
            }
            return -1;
        }

        private void clear() {
            if (literal != null) java.util.Arrays.fill(literal, '\0');
            literal = null;
            discard(pending.length());
        }

        private void discard(int count) {
            for (int index = 0; index < count; index++) pending.setCharAt(index, '\0');
            pending.delete(0, count);
        }
    }

    private synchronized void append(String data) {
        if (ended != 0) return;
        if (dedicated != null) {
            if (suppress) return;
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
        state = result;
        exitCode = code;
        ended = System.nanoTime();
        process = null;
        if (dedicated != null) {
            var channel = dedicated;
            dedicated = null;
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
        Map<String, Object> auth = request == null ? Map.of() : request.publicStatus();
        synchronized (this) {
            var result = new LinkedHashMap<String, Object>();
            result.put("processHandle", handle);
            result.put("shellHandle", shellHandle);
            Object authState = auth.get("status");
            String status = state;
            if ("starting".equals(state) && ("authentication_required".equals(authState)
                    || "additional_interaction_required".equals(authState))) {
                status = "authentication_required";
                result.put("authentication", auth);
            }
            result.put("status", status);
            result.put("active", ended == 0);
            if (command != null) {
                result.put("secureInput", true);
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
        if (dedicated != null) {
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
        if (process == null || !process.isActive()) return false;
        var shell = process.getShell();
        var out = process.getOutputStream();
        out.write((input + (newline ? shell.getNewline() : ""))
                .getBytes(Charset.forName(shell.getCharacterEncoding())));
        out.flush();
        return true;
    }
}
