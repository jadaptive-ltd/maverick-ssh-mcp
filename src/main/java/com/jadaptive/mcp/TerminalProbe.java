package com.jadaptive.mcp;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/** A bounded read by an installed gate on an idle, locked terminal. No MCP tool exposes this. */
final class TerminalProbe {
    private TerminalProbe() {}

    static String read(HandleRegistry registry, Map<String, Object> args, String command) throws Exception {
        var shell = registry.expectShell((String) args.get("shellHandle")).orElseThrow();
        var terminal = registry.terminalHandle(args);
        if (command.length() > 4096 || command.chars().anyMatch(Character::isISOControl)
                || registry.activeProcess(terminal) != null) throw new IOException();
        var read = new FutureTask<String>(() -> {
            var process = shell.executeCommand(command, false, false);
            var input = process.getInputStream();
            var output = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int n; (n = input.read(buf)) != -1;) {
                process.clearOutput();
                if (output.size() + n > 400_000) throw new IOException();
                output.write(buf, 0, n);
            }
            if (process.getExitCode() != 0) throw new IOException();
            return output.toString(java.nio.charset.StandardCharsets.US_ASCII);
        });
        Thread.startVirtualThread(read);
        try {
            return read.get(5, TimeUnit.SECONDS);
        } catch (Exception failure) {
            read.cancel(true);
            registry.closeShell(terminal);
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new IOException("Inspection unavailable");
        }
    }
}
