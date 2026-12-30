package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sshtools.client.SessionChannelNG;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.client.shell.ExpectShell;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(45)
class ManagedSecretsOpenSshTest {
    @org.junit.jupiter.api.io.TempDir Path directory;
    private static final String FIRST = "dummy punctuation !@$%&*()[]{}:;? 'quoted' \n";
    private static final String SECOND = "dummy-alt +=/.,~| trailing newline\n";
    private static final String OLD = "dummy-old-exported";

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"bash","zsh"})
    void injectsSecretsIntoChildrenAndRestoresTheInteractiveEnvironment(String shellName) throws Exception {
        assumeTrue(Files.isExecutable(Path.of("/bin/"+shellName)));
        try (var session = openSession(shellName)) {
            run(session, "remote_test_dir=$(mktemp -d \"${TMPDIR:-/tmp}/managed-secrets.XXXXXX\") && "
                    + "chmod 700 \"$remote_test_dir\" && remote_test_dir=$(cd \"$remote_test_dir\" && pwd) && mkdir \"$remote_test_dir/start\" \"$remote_test_dir/after\" && "
                    + "export WP_TEST_VALUE='" + OLD + "' && unset WP_TEST_ALT && "
                    + "exec 9>\"$remote_test_dir/fd9\" && printf before >&9 && cd \"$remote_test_dir/start\" && "
                    + "printf '%s\\n' ready", List.of()).assertSucceeded("ready");

            var values = Map.of("WP_TEST_VALUE", FIRST, "WP_TEST_ALT", SECOND);
            AutoCloseable environment = install(session.client, session.shell, values);
            boolean handedOff = false;
            try {
                String command = "cd \"$remote_test_dir/after\"; "
                        + "if /bin/sh -c 'first=$(printf %s \"$WP_TEST_VALUE\" | shasum -a 256 | awk '\\''{print $1}'\\''); "
                        + "second=$(printf %s \"$WP_TEST_ALT\" | shasum -a 256 | awk '\\''{print $1}'\\''); "
                        + "test \"$first\" = " + sha256(FIRST) + " && test \"$second\" = " + sha256(SECOND)
                        + "'; then printf '%s\\n' managed-ok; else printf '%s\\n' managed-failed; fi; (exit 17)";
                var result = run(session, command, values.values(), environment);
                handedOff = true;
                assertEquals(17, result.exitCode());
                assertTrue(result.output().contains("managed-ok"), result.output());
                assertFalse(result.output().contains("managed-failed"));
                assertFalse(result.output().contains("dummy punctuation"));
                assertFalse(result.output().contains("dummy-alt"));
            } finally {
                if (!handedOff) environment.close();
            }

            run(session, "test \"$PWD\" -ef \"$remote_test_dir/after\" || echo cwd-failed; test \"$WP_TEST_VALUE\" = dummy-old-exported || echo old-failed; test -z \"${WP_TEST_ALT+x}\" || echo unset-failed; if test \"$PWD\" -ef \"$remote_test_dir/after\" "
                    + "&& /bin/sh -c 'old=$(printf %s \"$WP_TEST_VALUE\" | shasum -a 256 | awk '\\''{print $1}'\\''); "
                    + "test \"$old\" = " + sha256(OLD) + " && test -z \"${WP_TEST_ALT+x}\"'; then "
                    + "printf after >&9; exec 9>&-; "
                    + "if test \"$(cat \"$remote_test_dir/fd9\")\" = beforeafter; then printf '%s\\n' cleanup-ok; "
                    + "else printf '%s\\n' fd-failed; fi; else printf '%s\\n' cleanup-failed; fi; "
                    + "rm -rf -- \"$remote_test_dir\"; test ! -e \"$remote_test_dir\"", List.of())
                    .assertSucceeded("cleanup-ok");
        }
    }

    @Test
    void deliversManagedInteractiveInputAndRedactsItsOutput() throws Exception {
        try (var session = openSession("bash");
                var broker = new SshAuthenticationBroker(Duration.ofSeconds(10))) {
            broker.setInteractionProvider(new InteractionProvider() {
                @Override public String name() { return "openssh-test"; }
                @Override public AutoCloseable start(Requests requests) { return () -> {}; }
            });

            String value = "dummy-interactive secret !?[]";
            var registry = new HandleRegistry();
            String sshHandle = registry.registerSsh(session.client);
            String terminal = registry.registerShell(session.channel, sshHandle);
            String shellHandle = registry.registerExpectShell(session.shell, terminal);
            var process = new ManagedShellProcess(shellHandle, terminal, () -> {});
            String processHandle = registry.registerProcess(process);
            String cmd = "printf 'managed-input?'; IFS= read -r answer; printf 'echo:%s\\n' \"$answer\"";
            process.startCommand(session.shell.executeCommand(cmd, false, false), cmd, session.channel::close);
            String prompt = awaitOutput(process, "managed-input?");
            var vault = new ManagedSecrets(directory.resolve("vault"), ManagedSecretsTest.encryption());
            var scope = Map.<String,Object>of("sshHandle",sshHandle);
            var create = ManagedSecretTools.create(vault,broker,registry,"fixture",null,
                    Map.of("name","WORDPRESS_TEST","sshHandle",sshHandle));
            AuthenticationWait.ready(create);
            assertTrue(create.answer(create.interactiveChallenge().challengeId(),List.of(value)));
            assertEquals("completed", AuthenticationWait.ready(create::snapshot).get("status"));
            vault.put(new ManagedSecrets.Entry("other", "", "other@localhost:22","ASK",true),"dummy");
            var listed = ManagedSecretTools.list(vault,registry,scope).toString();
            assertTrue(listed.contains("WORDPRESS_TEST"));
            assertFalse(listed.contains(value) || listed.contains("other@"));
            var request = ManagedSecretTools.inject(vault, broker, registry, "fixture", null,
                    Map.of("processHandle",processHandle,"name","WORDPRESS_TEST"));
            AuthenticationWait.ready(request);
            assertEquals("managed-secret-use",request.interactiveChallenge().method());
            assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of("APPROVE")));
            assertEquals("completed", AuthenticationWait.ready(request::snapshot).get("status"));
            assertFalse(request.snapshot().toString().contains(value));

            var result = session.finish(process, prompt);
            assertEquals(0, result.exitCode());
            assertTrue(result.output().contains("echo:[redacted]"), result.output());
            assertFalse(result.output().contains("dummy-interactive"));

            var args = Map.<String,Object>of("shellHandle", shellHandle, "secrets",
                    Map.of("WP_TEST", "WORDPRESS_TEST"), "cmd", "printf 'env:%s\\n' \"$WP_TEST\"");
            var started = McpToolset.startManagedCommand(args, registry, broker, vault, "fixture", null, "shell_exec");
            assertFalse(Boolean.TRUE.equals(started.isError()), started.toString());
            var pending = (Map<?,?>) started.structuredContent();
            var approval = broker.get((String) pending.get("operationId"), "fixture");
            AuthenticationWait.ready(approval);
            var challenge = approval.interactiveChallenge();
            assertTrue(challenge.fields().getFirst().label().contains("WP_TEST=WORDPRESS_TEST"));
            assertTrue(approval.answer(challenge.challengeId(), List.of("APPROVE")));
            assertEquals("completed", AuthenticationWait.ready(approval::snapshot).get("status"));
            var output = session.finish(registry.process((String) pending.get("processHandle")), "");
            assertTrue(output.output().contains("env:[redacted]"), output.output());
            assertFalse(output.output().contains("dummy-interactive"));
            run(session, "test -z \"${WP_TEST+x}\" && echo restored", List.of()).assertSucceeded("restored");
        }
    }

    private static Session openSession(String shellName) throws Exception {
        assumeTrue("1".equals(System.getenv("MAVERICK_MANAGED_SECRETS_OPENSSH")));
        int port = Integer.parseInt(required("MAVERICK_MANAGED_SECRETS_OPENSSH_PORT"));
        String username = required("MAVERICK_MANAGED_SECRETS_OPENSSH_USER");
        Path identity = Path.of(required("MAVERICK_MANAGED_SECRETS_OPENSSH_IDENTITY"));
        Path knownHosts = Path.of(required("MAVERICK_MANAGED_SECRETS_OPENSSH_KNOWN_HOSTS"));
        assumeTrue(Files.isRegularFile(identity) && Files.isRegularFile(knownHosts));

        SshClient client = SshClientBuilder.create()
                .withTarget("127.0.0.1", port)
                .withUsername(username)
                .withPrivateKeyFile(identity)
                .withKnownHosts(knownHosts)
                .withConnectTimeout(Duration.ofSeconds(10))
                .build();
        if (!client.isConnected() || !client.isAuthenticated()) {
            client.close();
            fail("Synergy did not authenticate with the disposable OpenSSH server");
        }

        SessionChannelNG channel = client.openSessionChannel(10_000, false);
        var pty = channel.allocatePseudoTerminal("xterm", 80, 24).waitFor(10_000);
        assertTrue(pty.isDoneAndSuccess(), "PTY allocation failed");
        String shellCommand = shellName.equals("bash")
                ? "/bin/bash --noprofile --norc -i"
                : "/bin/zsh -f -i";
        var command = channel.executeCommand(shellCommand).waitFor(10_000);
        assertTrue(command.isDoneAndSuccess(), "interactive shell start failed");
        ExpectShell shell = ExpectShell.ExpectShellBuilder.create()
                .withSession(channel)
                .withOS(ExpectShell.OS_DARWIN)
                .withoutDetectSettings()
                .withStartupTimeout(Duration.ofSeconds(10))
                .build();
        return new Session(client, channel, shell, username, port);
    }

    private static AutoCloseable install(SshClient client, ExpectShell shell, Map<String, String> values)
            throws Exception {
        return ManagedSecretEnvironment.install(client, shell, values);
    }

    private static Result run(Session session, String command, List<String> secretValues) throws Exception {
        return run(session, command, secretValues, null);
    }

    private static Result run(Session session, String command, java.util.Collection<String> secretValues,
            AutoCloseable environment) throws Exception {
        return session.finish(session.start(command, secretValues, environment), "");
    }

    private static String awaitOutput(ManagedShellProcess process, String expected) throws Exception {
        StringBuilder output = new StringBuilder();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (System.nanoTime() < deadline) {
            output.append(process.view("openssh-process", 8192).get("output"));
            if (output.indexOf(expected) >= 0) return output.toString();
            if (!process.active()) break;
            Thread.sleep(10);
        }
        fail("Missing output " + expected + " in " + output);
        return output.toString();
    }

    private static String required(String name) {
        String value = System.getenv(name);
        assertNotNull(value, "Missing " + name);
        assertFalse(value.isBlank(), "Blank " + name);
        return value;
    }

    private static String sha256(String value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private record Result(int exitCode, String output) {
        void assertSucceeded(String marker) {
            assertEquals(0, exitCode, output);
            assertTrue(output.contains(marker), output);
            assertFalse(output.contains("failed"), output);
        }
    }

    private static final class Session implements AutoCloseable {
        final SshClient client;
        final SessionChannelNG channel;
        final ExpectShell shell;
        final String username;
        final int port;

        Session(SshClient client, SessionChannelNG channel, ExpectShell shell, String username, int port) {
            this.client = client;
            this.channel = channel;
            this.shell = shell;
            this.username = username;
            this.port = port;
        }

        ManagedShellProcess start(String command, java.util.Collection<String> secretValues,
                AutoCloseable environment) throws Exception {
            var process = new ManagedShellProcess("openssh-shell", "openssh-terminal", () -> {});
            process.startCommand(shell.executeCommand(command, false, false), command, channel::close,
                    secretValues, environment);
            return process;
        }

        Result finish(ManagedShellProcess process, String prefix) throws Exception {
            StringBuilder output = new StringBuilder(prefix);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            while (System.nanoTime() < deadline) {
                output.append(process.view("openssh-process", 8192).get("output"));
                if (!process.active()) break;
                Thread.sleep(10);
            }
            assertFalse(process.active(), "Remote command did not finish");
            var finalView = process.view("openssh-process", 8192);
            output.append(finalView.get("output"));
            Object exitCode = finalView.get("exitCode");
            assertNotNull(exitCode, finalView.toString());
            return new Result((Integer) exitCode, output.toString());
        }

        @Override public void close() throws java.io.IOException {
            channel.close();
            client.close();
        }
    }
}
