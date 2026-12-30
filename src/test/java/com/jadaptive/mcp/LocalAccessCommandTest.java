package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class LocalAccessCommandTest {
    @TempDir
    Path directory;

    @Test
    void managesAccountsAndTokensAgainstALivePolicyReader() throws Exception {
        Path state = directory.resolve("access");
        var store = new FileLocalAccessStore(state);
        var accounts = new SshServerAccess(store);
        var tokens = new DirectMcpTokens(store, accounts);
        Path key = directory.resolve("fixture-key");
        Files.writeString(key, "fixture private key");
        cli(state, "add_account", "--alias", "development", "--host", "example.test",
                "--username", "coder", "--key-file", key.toString());
        assertTrue(cli(state, "accounts").contains("development"));
        assertFalse(Files.readString(state.resolve("ssh-accounts.json")).contains("fixture private key"));

        String issued = cli(state, "create_token", "--name", "Desktop", "--grant", "coder@development");
        String listed = cli(state, "tokens");
        assertTrue(listed.contains("coder@development"));
        assertFalse(listed.contains(issued));
        var first = tokens.authenticate(issued);
        assertNotNull(first);
        assertEquals("fixture private key", first.gate().authorize("development", null, "coder").privateKey());
        assertThrows(ToolPermissionDenied.class, () -> first.gate().authorize("development", null, "root"));
        String rotated = cli(state, "rotate_token", "--id", first.id());
        assertFalse(tokens.active(first.id()));
        assertNull(tokens.authenticate(issued));
        var second = tokens.authenticate(rotated);
        assertNotNull(second);
        cli(state, "revoke_token", "--id", second.id());
        assertFalse(tokens.active(second.id()));
        assertNull(tokens.authenticate(rotated));
        cli(state, "remove_account", "--alias", "development", "--username", "coder");
        assertEquals("[]", cli(state, "accounts"));
    }

    @Test
    void appliesSameDestinationModeToNamedTokensAndNodeConnections() throws Exception {
        var store = new FileLocalAccessStore(directory.resolve("policy"));
        var mode = new java.util.concurrent.atomic.AtomicReference<>(SshDestinationPolicy.OPEN);
        var accounts = new SshServerAccess(store, mode::get);
        var tokens = new DirectMcpTokens(store, accounts);
        var mapper = new tools.jackson.databind.ObjectMapper();
        accounts.add(mapper.readTree("""
                {"alias":"local","host":"localhost","username":"deploy"}
                """));
        accounts.add(mapper.readTree("""
                {"alias":"remote","host":"dev.example.test","username":"deploy","port":2222}
                """));
        var request = mapper.createObjectNode().put("name", "Desktop").put("days", 1);
        var grants = request.putArray("grants");
        accounts.list().forEach(account -> grants.add((String) account.get("id")));
        var direct = tokens.authenticate(tokens.create(request)).gate();

        for (SshConnectionGate gate : List.of(accounts, direct)) {
            mode.set(SshDestinationPolicy.OPEN);
            assertEquals(new SshConnectionGate.Target("other.example.test", 22, null, null, null, null, "operator"),
                    gate.authorize("other.example.test", null, "operator"));
            mode.set(SshDestinationPolicy.STRICT);
            assertEquals(2222, gate.authorize("remote", null, "deploy").port());
            assertThrows(ToolPermissionDenied.class, () -> gate.authorize("remote", 22, "deploy"));
            assertThrows(ToolPermissionDenied.class, () -> gate.authorize("remote", null, "operator"));
            mode.set(SshDestinationPolicy.LOCALHOST);
            assertEquals("127.0.0.1", gate.authorize("local", null, "deploy").host());
            assertThrows(ToolPermissionDenied.class, () -> gate.authorize("remote", null, "deploy"));
        }
    }

    private static String cli(Path state, String... options) {
        var args = new ArrayList<>(List.of("--access-state-dir", state.toString(), "access"));
        args.addAll(List.of(options));
        var output = new StringWriter();
        var errors = new StringWriter();
        var cli = new CommandLine(new MaverickMcpApplication());
        cli.setOut(new PrintWriter(output));
        cli.setErr(new PrintWriter(errors));
        assertEquals(0, cli.execute(args.toArray(String[]::new)), errors.toString());
        return output.toString().strip();
    }
}
