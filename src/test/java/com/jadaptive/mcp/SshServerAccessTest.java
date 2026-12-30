package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.ObjectMapper;

class SshServerAccessTest {
    @TempDir
    Path directory;

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void omittedUsernameSelectsExactlyOneGrantedAccount() throws Exception {
        var mode = new AtomicReference<>(SshDestinationPolicy.OPEN);
        var access = new SshServerAccess(new FileLocalAccessStore(directory.resolve("aliases")), mode::get);
        var account = mapper.createObjectNode().put("alias", "jlabs").put("host", "lab.example.test")
                .put("port", 2222).put("username", "Administrator");
        access.add(account);
        String grant = (String) access.list().getFirst().get("id");
        assertEquals("Administrator", access.authorize("JLabs", null, null).username());
        assertEquals(2222, access.authorize("jlabs", null, null).port());
        assertEquals("Administrator", access.authorize("LAB.EXAMPLE.TEST.", 2222, null).username());
        assertThrows(ToolPermissionDenied.class, () -> access.authorize("unknown", null, null));
        assertThrows(ToolPermissionDenied.class, () -> access.authorize("jlabs", 22, null));
        assertThrows(ToolPermissionDenied.class, () -> access.authorize("jlabs", null, ""));
        assertThrows(ToolPermissionDenied.class, () -> access.authorize("jlabs", null, null, Set.of()));
        access.add(account.put("username", "operator"));
        for (var policy : List.of(SshDestinationPolicy.OPEN, SshDestinationPolicy.STRICT)) {
            mode.set(policy);
            assertThrows(ToolPermissionDenied.class, () -> access.authorize("jlabs", null, null));
            assertEquals("Administrator", access.authorize("jlabs", null, null, Set.of(grant)).username());
            assertEquals("operator", access.authorize("jlabs", null, "operator").username());
        }
        mode.set(SshDestinationPolicy.LOCALHOST);
        assertThrows(ToolPermissionDenied.class, () -> access.authorize("jlabs", null, null, Set.of(grant)));
    }

    @Test
    void editsCredentialsAndAliasWithoutRotatingGrant() throws Exception {
        var state = new CountingStore(new FileLocalAccessStore(directory.resolve("access")));
        var inventoryChecks = new AtomicInteger();
        var access = new SshServerAccess(state, () -> SshDestinationPolicy.STRICT, inventory(
                () -> inventoryChecks.incrementAndGet()));
        access.add(mapper.readTree("""
                {"alias":"build","host":"build.example.test","username":"runner",
                 "password":"old-password","privateKey":"old-key","passphrase":"old-passphrase"}
                """));
        String id = (String) access.list().getFirst().get("id");
        int writesAfterAdd = state.writes();

        access.update(mapper.readTree("""
                {"id":"%s","alias":"release","password":"new-password","privateKey":"  "}
                """.formatted(id)));

        assertEquals(writesAfterAdd + 1, state.writes(), "one CAS save per edit");
        assertEquals(1, inventoryChecks.get(), "credential and alias edits do not recheck inventory");
        assertEquals(id, access.list().getFirst().get("id"));
        var target = access.authorize("release", 22, "runner", Set.of(id));
        assertEquals("new-password", target.password());
        assertEquals("old-key", target.privateKey());
        assertEquals("old-passphrase", target.passphrase());

        access.update(mapper.readTree("""
                {"id":"%s","clearPassword":true,"clearPassphrase":true}
                """.formatted(id)));
        target = access.authorize("release", 22, "runner");
        assertNull(target.password());
        assertEquals("old-key", target.privateKey());
        assertNull(target.passphrase());
    }

    @Test
    void identityEditsDiscardSecretsAndRotateGrant() throws Exception {
        var state = new CountingStore(new FileLocalAccessStore(directory.resolve("identity")));
        var inventoryChecks = new AtomicInteger();
        var access = new SshServerAccess(state, () -> SshDestinationPolicy.STRICT, inventory(
                () -> inventoryChecks.incrementAndGet()));
        access.add(mapper.readTree("""
                {"alias":"deploy","host":"old.example.test","port":2222,"username":"old-user",
                 "password":"password","privateKey":"key","passphrase":"passphrase"}
                """));
        String oldId = (String) access.list().getFirst().get("id");

        access.update(mapper.readTree("""
                {"id":"%s","host":"new.example.test","port":2200,"password":"new-password"}
                """.formatted(oldId)));
        String endpointId = (String) access.list().getFirst().get("id");
        assertNotEquals(oldId, endpointId);
        assertThrows(ToolPermissionDenied.class,
                () -> access.authorize("deploy", 2200, "old-user", Set.of(oldId)));
        var target = access.authorize("deploy", 2200, "old-user", Set.of(endpointId));
        assertEquals("new-password", target.password());
        assertNull(target.privateKey());
        assertNull(target.passphrase());
        assertEquals(3, inventoryChecks.get(), "authorization also checks the current endpoint");

        int checksBeforeUsernameEdit = inventoryChecks.get();
        access.update(mapper.readTree("""
                {"id":"%s","username":"new-user"}
                """.formatted(endpointId)));
        String usernameId = (String) access.list().getFirst().get("id");
        assertNotEquals(endpointId, usernameId);
        assertEquals(checksBeforeUsernameEdit + 1, inventoryChecks.get(),
                "username identity edits recheck inventory");
        target = access.authorize("deploy", 2200, "new-user", Set.of(usernameId));
        assertNull(target.password());
        assertNull(target.privateKey());
        assertNull(target.passphrase());
    }

    @Test
    void failedUpdatesLeaveStoredAccountAndWriteCountUnchanged() throws Exception {
        var state = new CountingStore(new FileLocalAccessStore(directory.resolve("failures")));
        var denyInventory = new AtomicBoolean();
        var access = new SshServerAccess(state, () -> SshDestinationPolicy.STRICT, new SshServerAccess.Inventory() {
            @Override
            public void check(String host, int port) throws ToolPermissionDenied {
                if (denyInventory.get()) throw new ToolPermissionDenied("inventory rejected");
            }

            @Override
            public void authenticated(String host, int port, com.sshtools.client.SshClient client) {}
        });
        access.add(mapper.readTree("""
                {"alias":"one","host":"one.example.test","username":"runner","password":"secret"}
                """));
        String id = (String) access.list().getFirst().get("id");
        String original = state.read(LocalAccessStore.Section.SSH_SERVERS);
        int writes = state.writes();

        assertThrows(IllegalArgumentException.class, () -> access.update(mapper.readTree("""
                {"id":"%s","password":"replacement","clearPassword":true}
                """.formatted(id))));
        assertThrows(IllegalArgumentException.class, () -> access.update(mapper.readTree("""
                {"id":"%s","clearPassword":"yes"}
                """.formatted(id))));
        assertThrows(IllegalArgumentException.class, () -> access.update(mapper.readTree("""
                {"id":"%s","port":70000}
                """.formatted(id))));
        denyInventory.set(true);
        assertThrows(ToolPermissionDenied.class, () -> access.update(mapper.readTree("""
                {"id":"%s","host":"denied.example.test"}
                """.formatted(id))));

        assertEquals(writes, state.writes());
        assertEquals(original, state.read(LocalAccessStore.Section.SSH_SERVERS));
        denyInventory.set(false);
        assertEquals("secret", access.authorize("one", 22, "runner").password());
    }

    @Test
    void rejectsAliasCollisionExceptForTheSelectedAccount() throws Exception {
        var state = new CountingStore(new FileLocalAccessStore(directory.resolve("aliases")));
        var access = new SshServerAccess(state);
        access.add(mapper.readTree("""
                {"alias":"shared","host":"ssh.example.test","username":"alice"}
                """));
        access.add(mapper.readTree("""
                {"alias":"shared","host":"ssh.example.test","username":"bob"}
                """));
        String alice = (String) access.list().getFirst().get("id");
        access.update(mapper.readTree("""
                {"id":"%s","username":"alice","password":"secret"}
                """.formatted(alice)));
        assertEquals(alice, access.list().getFirst().get("id"));

        String before = state.read(LocalAccessStore.Section.SSH_SERVERS);
        assertThrows(IllegalArgumentException.class, () -> access.update(mapper.readTree("""
                {"id":"%s","username":"bob"}
                """.formatted(alice))));
        assertEquals(before, state.read(LocalAccessStore.Section.SSH_SERVERS));
    }

    @Test
    void adminMetadataDecryptsLegacyIdsAndNeverIncludesSecrets() throws Exception {
        var delegate = new FileLocalAccessStore(directory.resolve("metadata"));
        var state = new CountingStore(delegate);
        var access = new SshServerAccess(state);
        access.add(mapper.readTree("""
                {"alias":"legacy","host":"legacy.example.test","username":"operator",
                 "password":"legacy-password-secret","privateKey":"legacy-private-key-secret",
                 "passphrase":"legacy-passphrase-secret"}
                """));
        String persisted = delegate.read(LocalAccessStore.Section.SSH_SERVERS);
        var rows = (tools.jackson.databind.node.ArrayNode) mapper.readTree(persisted);
        ((tools.jackson.databind.node.ObjectNode) rows.get(0)).remove("id");
        String legacy = mapper.writeValueAsString(rows);
        delegate.write(LocalAccessStore.Section.SSH_SERVERS, persisted, legacy);

        var reopenedState = new CountingStore(delegate);
        var reopened = new SshServerAccess(reopenedState);
        List<Map<String, Object>> cheap = reopened.list();
        assertEquals(0, reopenedState.encryptionProviders());
        var admin = reopened.listForAdmin();
        assertEquals(1, reopenedState.encryptionProviders());
        assertEquals(Boolean.TRUE, admin.getFirst().get("hasPassword"));
        assertEquals(Boolean.TRUE, admin.getFirst().get("hasPrivateKey"));
        assertEquals(Boolean.TRUE, admin.getFirst().get("hasPassphrase"));
        String serialized = mapper.writeValueAsString(admin);
        assertFalse(serialized.contains("legacy-password-secret"));
        assertFalse(serialized.contains("legacy-private-key-secret"));
        assertFalse(serialized.contains("legacy-passphrase-secret"));
        assertTrue(((String) cheap.getFirst().get("id")).matches("[0-9a-f-]{36}"));

        String legacyId = (String) cheap.getFirst().get("id");
        reopened.update(mapper.readTree("""
                {"id":"%s","alias":"renamed"}
                """.formatted(legacyId)));
        assertEquals(legacyId, reopened.list().getFirst().get("id"));
    }

    @Test
    void openPolicyResolvesAliasesWithoutChangingRawHostPrecedence() throws Exception {
        var state = new FileLocalAccessStore(directory.resolve("open"));
        var configured = new SshServerAccess(state);
        configured.add(mapper.readTree("""
                {"alias":"friendly-name","host":"ssh.example.test.","port":2222,
                 "username":"runner","password":"saved-secret"}
                """));
        configured.add(mapper.readTree("""
                {"alias":"ssh.example.test","host":"collision.example.test","port":2222,
                 "username":"runner","password":"collision-secret"}
                """));
        String grant = (String) configured.list().stream()
                .filter(account -> "friendly-name".equals(account.get("alias")))
                .findFirst().orElseThrow().get("id");
        var checked = new AtomicReference<String>();
        var access = new SshServerAccess(state, () -> SshDestinationPolicy.OPEN, new SshServerAccess.Inventory() {
            @Override
            public void check(String host, int port) {
                fail("legacy endpoint-only check should not be used");
            }

            @Override
            public void check(String host, int port, String username) {
                checked.set(host + ":" + port + ":" + username);
            }

            @Override
            public void authenticated(String host, int port, com.sshtools.client.SshClient client) {}
        });

        String conflictingGrant = (String) configured.list().stream()
                .filter(account -> "ssh.example.test".equals(account.get("alias")))
                .findFirst().orElseThrow().get("id");
        assertThrows(ToolPermissionDenied.class,
                () -> access.authorize("ssh.example.test", null, null, Set.of(conflictingGrant)));
        assertEquals("runner", access.authorize("ssh.example.test", 2222, null, Set.of(grant)).username());
        var trusted = access.authorize("FRIENDLY-NAME", null, "runner");
        assertEquals("ssh.example.test.", trusted.host());
        assertEquals(2222, trusted.port());
        assertEquals("saved-secret", trusted.password());
        assertEquals("ssh.example.test.:2222:runner", checked.get());

        var granted = access.authorize("Friendly-Name", null, "runner", Set.of(grant));
        assertEquals("ssh.example.test.", granted.host());
        assertEquals(2222, granted.port());
        assertEquals("saved-secret", granted.password());
        assertEquals("ssh.example.test.:2222:runner", checked.get());

        var ungranted = access.authorize("friendly-name", null, "runner", Set.of("different"));
        assertEquals("ssh.example.test.", ungranted.host());
        assertEquals(2222, ungranted.port());
        assertNull(ungranted.password());
        assertEquals("ssh.example.test.:2222:runner", checked.get());
        assertThrows(ToolPermissionDenied.class,
                () -> access.authorize("friendly-name", 22, "runner"));

        var raw = access.authorize("SSH.EXAMPLE.TEST", 2222, "runner");
        assertEquals("SSH.EXAMPLE.TEST", raw.host());
        assertEquals("saved-secret", raw.password());
        assertEquals("SSH.EXAMPLE.TEST:2222:runner", checked.get());

        var unknown = access.authorize("unknown.example.test", null, "other");
        assertEquals("unknown.example.test", unknown.host());
        assertEquals(22, unknown.port());
        assertNull(unknown.password());
        assertEquals("unknown.example.test:22:other", checked.get());
    }

    @Test
    void discoveryIsIdempotentAndUsesNormalizedIdentity() throws Exception {
        var state = new CountingStore(new FileLocalAccessStore(directory.resolve("discovery")));
        var access = new SshServerAccess(state);
        access.discover("Example.TEST.", 2222, "runner");
        assertEquals(1, access.list().size());
        assertEquals("example.test", access.list().getFirst().get("alias"));
        assertEquals(Boolean.FALSE, access.list().getFirst().get("hasCredentials"));

        int writes = state.writes();
        access.discover("example.test", 2222, "runner");
        assertEquals(writes, state.writes());
        assertEquals(1, access.list().size());

        access.add(mapper.readTree("""
                {"alias":"taken.example.test","host":"other.example.test","username":"runner"}
                """));
        access.discover("Taken.example.test", 2222, "runner");
        assertEquals(3, access.list().size());
        assertNotEquals("taken.example.test", access.list().get(2).get("alias"));
        assertThrows(IllegalArgumentException.class, () -> access.add(mapper.readTree("""
                {"alias":"duplicate","host":"EXAMPLE.TEST.","port":2222,"username":"runner"}
                """)));
    }

    @Test
    void normalizedHostHandlesLoopbacksAndIpv6() {
        assertEquals("example.test", SshServerAccess.normalizedHost("EXAMPLE.TEST."));
        assertEquals("127.0.0.1", SshServerAccess.normalizedHost("LOCALHOST."));
        assertEquals("::1", SshServerAccess.normalizedHost("0000:0000:0000:0000:0000:0000:0000:0001"));
    }

    private static SshServerAccess.Inventory inventory(Runnable check) {
        return new SshServerAccess.Inventory() {
            @Override
            public void check(String host, int port) {
                check.run();
            }

            @Override
            public void authenticated(String host, int port, com.sshtools.client.SshClient client) {}
        };
    }

    private static final class CountingStore implements LocalAccessStore {
        private final LocalAccessStore delegate;
        private int writes;
        private int encryptionProviders;

        private CountingStore(LocalAccessStore delegate) {
            this.delegate = delegate;
        }

        @Override
        public String read(Section section) {
            return delegate.read(section);
        }

        @Override
        public void write(Section section, String expected, String value) throws java.io.IOException {
            writes++;
            delegate.write(section, expected, value);
        }

        @Override
        public SoftwareEncryptionProvider newSshEncryptionProvider() throws java.io.IOException {
            encryptionProviders++;
            return delegate.newSshEncryptionProvider();
        }

        int writes() {
            return writes;
        }

        int encryptionProviders() {
            return encryptionProviders;
        }
    }
}
