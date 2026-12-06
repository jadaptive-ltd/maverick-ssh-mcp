package com.jadaptive.mcp;

import com.sshtools.client.shell.ShellProcess;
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

    private synchronized void append(String data) {
        if (ended != 0) return;
        int overflow = output.length() + data.length() - OUTPUT_LIMIT;
        if (overflow > 0) {
            output.delete(0, overflow);
            truncated = true;
        }
        output.append(data);
    }

    synchronized void finish(String result, Integer code) {
        if (ended != 0) return;
        state = result;
        exitCode = code;
        ended = System.nanoTime();
        process = null;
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
