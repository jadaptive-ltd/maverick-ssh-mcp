package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sshtools.client.shell.ExpectShell;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

class ManagedShellProcessTest {
    @Test
    @Timeout(10)
    void readsPromptBeforeExitAndSendsInputOnlyToTheRunningProcess() throws Exception {
        assumeTrue(Files.isExecutable(Path.of("/bin/sh")));
        var terminal = new ProcessBuilder("/bin/sh").redirectErrorStream(true).start();
        try {
            // A real SSH PTY maps terminal carriage returns to line feeds.
            var terminalInput = new java.io.FilterOutputStream(terminal.getOutputStream()) {
                @Override
                public void write(int value) throws java.io.IOException {
                    out.write(value == '\r' ? '\n' : value);
                }
            };
            var shell = ExpectShell.ExpectShellBuilder.create()
                    .withOS(ExpectShell.OS.LINUX)
                    .withInput(terminal.getInputStream()).withOutput(terminalInput)
                    .withoutDetectSettings().build();
            var released = new AtomicInteger();
            var command = new ManagedShellProcess("shell-test", "terminal-test", released::incrementAndGet);
            command.start(shell.executeCommand("printf 'Confirm? '; read answer; printf 'Answer: %s\\n' \"$answer\"",
                    false, false), null, terminal::destroyForcibly);
            terminal.getOutputStream().flush();

            var prompt = new StringBuilder();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (prompt.indexOf("Confirm?") < 0 && System.nanoTime() < deadline) {
                prompt.append(command.view("process-test", 8192).get("output"));
                Thread.sleep(10);
            }
            assertTrue(prompt.toString().contains("Confirm?"), () -> prompt + " " + command.view("process-test", 0));
            assertTrue(command.active());
            assertTrue(command.write("yes", true));
            command.await(3000);
            var result = command.view("process-test", 8192);
            assertEquals("exited", result.get("status"));
            assertEquals(0, result.get("exitCode"));
            assertTrue(result.get("output").toString().contains("Answer: yes"));
            assertEquals(true, result.get("outputDrained"));
            assertFalse(command.write("late", true));
            assertEquals(1, released.get());

            var next = new ManagedShellProcess("shell-test", "terminal-test", released::incrementAndGet);
            next.start(shell.executeCommand("false", false, false), null, terminal::destroyForcibly);
            terminalInput.flush();
            next.await(3000);
            assertEquals(1, next.view("process-next", 0).get("exitCode"));
            assertEquals(2, released.get());
        } finally {
            terminal.destroyForcibly();
        }
    }
}
