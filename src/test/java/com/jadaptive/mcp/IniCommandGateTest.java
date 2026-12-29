package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IniCommandGateTest {
    @TempDir Path directory;

    @Test
    void matchesExactTokensForBothPersistentAndStatelessCommands() throws Exception {
        var file = directory.resolve("policy.ini");
        Files.writeString(file, """
                [default]
                allow = uptime
                allow = systemctl status *

                [deploy@prod.internal]
                allow = systemctl restart (nginx|apache|mysql)

                [lee@other.ssh:2222]
                inherit-default = false
                allow = systemctl status postgresql
                """);
        var gate = new IniCommandGate(IniCommandGate.Mode.strict, file);
        var production = context("deploy", "prod.internal", 22);
        assertTrue(check(gate, production, "uptime").isEmpty());
        assertTrue(check(gate, production, "systemctl status any-service").isEmpty());
        assertTrue(check(gate, production, "systemctl restart apache").isEmpty());
        assertTrue(gate.verify(StandardGatedTool.SSH_EXEC, Map.of("command", "uptime"),
                Optional.of(production)).isEmpty());
        for (String denied : List.of("systemctl restart sshd", "systemctl status one two",
                "systemctl status $(id)", "uptime; id", "uptime > output", "uptime\nid", "alias")) {
            assertThrows(ToolPermissionDenied.class, () -> check(gate, production, denied), denied);
        }
        assertThrows(ToolPermissionDenied.class, () -> gate.verify(StandardGatedTool.SFTP_FILE_WRITE,
                Map.of(), Optional.of(production)));
        var other = context("lee", "other.ssh", 2222);
        assertTrue(check(gate, other, "systemctl status postgresql").isEmpty());
        assertThrows(ToolPermissionDenied.class, () -> check(gate, other, "uptime"));
        assertThrows(ToolPermissionDenied.class, () -> check(gate, context("other", "prod.internal", 22),
                "systemctl restart nginx"));
    }

    @Test
    void savesOnlyReviewedRulesForTheCurrentHostAndRetainsRepeatedKeys() throws Exception {
        var file = directory.resolve("policy.ini");
        var target = context("deploy", "prod.internal", 22);
        var gate = new IniCommandGate(IniCommandGate.Mode.interactive, file);
        var words = List.of("systemctl", "restart", "nginx");

        assertTrue(check(gate, target, "systemctl restart nginx").isPresent());
        assertTrue(gate.approve(target, words, List.of("once", "")));
        assertFalse(Files.exists(file));
        assertFalse(gate.approve(target, words, List.of("edit", "systemctl restart mysql")));
        assertTrue(gate.approve(target, words, List.of("edit", "systemctl restart (nginx|apache)")));
        assertTrue(gate.approve(target, List.of("uptime"), List.of("exact", "")));

        String saved = Files.readString(file);
        assertTrue(saved.contains("[deploy@prod.internal]"));
        assertEquals(2, saved.lines().filter(line -> line.stripLeading().startsWith("allow")).count());
        var strict = new IniCommandGate(IniCommandGate.Mode.strict, file);
        assertTrue(check(strict, target, "systemctl restart apache").isEmpty());
        assertTrue(check(strict, target, "uptime").isEmpty());
        assertThrows(ToolPermissionDenied.class, () -> check(strict, context("other", "prod.internal", 22), "uptime"));
    }

    @Test
    void checksReadPathsAndTunnelPortsAndHonorsFilesystemDeny() throws Exception {
        var file = directory.resolve("policy.ini");
        Files.writeString(file, """
                [deploy@prod.internal]
                filesystem = yes
                allow_sftp_path = /home/deploy/*
                allow_sftp_path = /opt/someapp/*
                tunnel = destination.local:2232
                tunnel = destination.remote:*

                [lee@other.ssh:2222]
                filesystem = no
                """);
        var gate = new IniCommandGate(IniCommandGate.Mode.strict, file);
        var target = context("deploy", "prod.internal", 22);
        assertTrue(gate.allowsDestination("deploy", "prod.internal", 22));
        assertFalse(gate.allowsDestination("other", "prod.internal", 22));
        assertFalse(gate.needsResourceApproval(target, sftp("/opt/someapp")));
        assertFalse(gate.needsResourceApproval(target, sftp("/opt/someapp/logs/app.log")));
        assertThrows(ToolPermissionDenied.class, () -> gate.needsResourceApproval(target, sftp("/opt/someapplication")));
        assertThrows(ToolPermissionDenied.class, () -> gate.needsResourceApproval(context("lee", "other.ssh", 2222),
                sftp("/opt/someapp")));
        assertFalse(gate.needsResourceApproval(target, new IniCommandGate.Approval("tunnel",
                "destination.local:2232", "destination.local:*")));
        assertFalse(gate.needsResourceApproval(target, new IniCommandGate.Approval("tunnel",
                "destination.remote:443", "destination.remote:*")));
        assertThrows(ToolPermissionDenied.class, () -> gate.needsResourceApproval(target,
                new IniCommandGate.Approval("tunnel", "destination.local:443", "destination.local:*")));

        var interactive = new IniCommandGate(IniCommandGate.Mode.interactive, file);
        assertTrue(interactive.needsResourceApproval(target, sftp("/var/log/app.log")));
        assertTrue(interactive.approve(target, sftp("/var/log/app.log"), List.of("exact", "")));
        assertFalse(gate.needsResourceApproval(target, sftp("/var/log/app.log")));
    }

    private static IniCommandGate.Approval sftp(String path) {
        return new IniCommandGate.Approval("allow_sftp_path", path, "/opt/*");
    }

    @Test
    void reviewRequiresSeparateChallengesAndExecutesOnce() throws Exception {
        try (var broker = new SshAuthenticationBroker(java.time.Duration.ofSeconds(10))) {
            broker.setInteractionProvider(new InteractionProvider() {
                public String name(){return "relay";}
                public boolean secureReview(String id){return true;}
                public AutoCloseable start(Requests requests){return () -> {};}
            });
            var count=new java.util.concurrent.atomic.AtomicInteger();
            var req=broker.startShellWithResult("bridge:prf_"+"a".repeat(64),"host",22,"user","fp",null,i->{
                if(!i.request("ci-review",List.of("cmd")).equals(List.of("allow_save"))) throw new IllegalStateException();
                if(!i.request("ci-allow",List.of("cmd")).equals(List.of("node"))) throw new IllegalStateException();
                return ()->Map.of("count",count.incrementAndGet());
            });
            assertEquals("authentication_required",req.initial().get("status"));
            var provider=broker.providerRequests();
            var first=provider.find(req.id).orElseThrow().challengeId();
            var once=InteractionProvider.Retention.ONCE;
            assertFalse(provider.respond(req.id,first,Map.of("field-0","node"),once));
            assertTrue(provider.respond(req.id,first,Map.of("field-0","allow_save"),once));
            assertEquals("additional_interaction_required",req.initial().get("status"));
            assertEquals(0,count.get());
            var second=provider.find(req.id).orElseThrow().challengeId();
            assertFalse(provider.respond(req.id,first,Map.of("field-0","node"),once));
            assertTrue(provider.respond(req.id,second,Map.of("field-0","node"),once));
            assertEquals("authenticated",req.initial().get("status"));
            assertFalse(provider.respond(req.id,second,Map.of("field-0","node"),once));
            assertEquals(1,count.get());
        }
    }

    @Test
    void localInteractionCanAuthorizeExactlyOnePendingInvocation() throws Exception {
        var file = directory.resolve("policy.ini");
        var target = context("deploy", "prod.internal", 22);
        var gate = new IniCommandGate(IniCommandGate.Mode.interactive, file);
        try (var broker = new SshAuthenticationBroker(java.time.Duration.ofSeconds(10));
                var handles = new HandleRegistry()) {
            var invocations = new java.util.concurrent.atomic.AtomicInteger();
            var command = List.of("systemctl", "restart", "nginx");
            var request = broker.startShellWithResult("bridge:prf_" + "a".repeat(64), "prod.internal", 22, "deploy", "SHA256:test",
                    null, interaction -> {
                        var response = interaction.request(IniCommandGate.APPROVAL, List.of(
                                "Approve systemctl restart nginx", "Edited rule"));
                        if (!gate.approve(target, command, response)) throw new IllegalStateException();
                        return () -> Map.of("invocation", invocations.incrementAndGet());
                    });
            assertEquals("authentication_required", request.initial().get("status"));
            assertNull(broker.get(request.id, "other"));
            var provider = broker.providerRequests();
            assertEquals("prf_" + "a".repeat(64), provider.bridgeProfile(request.id).orElseThrow());
            assertTrue(provider.bridgeProfile("unknown").isEmpty());
            var challenge = provider.find(request.id).orElseThrow();
            assertTrue(challenge.fields().stream().noneMatch(InteractionProvider.Field::masked));
            var answer = Map.of("field-0", "exact", "field-1", "");
            assertFalse(provider.respond(request.id, "bad-challenge", answer, InteractionProvider.Retention.ONCE));
            assertTrue(provider.respond(request.id, challenge.challengeId(), answer, InteractionProvider.Retention.ONCE));
            assertFalse(provider.respond(request.id, challenge.challengeId(), answer, InteractionProvider.Retention.ONCE));
            assertEquals("authenticated", request.initial().get("status"));
            assertTrue(check(gate, target, "systemctl restart nginx").isEmpty());
            var owner = "bridge:prf_" + "a".repeat(64);
            var args = Map.<String, Object>of("operationId", request.id);
            assertEquals("ssh_operation_status", request.snapshot().get("pollTool"));
            assertTrue(McpToolset.operationResult(broker, owner, "ssh_connect_complete", args).isError());
            assertTrue(McpToolset.operationResult(broker, "other", "ssh_operation_status", args).isError());
            assertEquals(1, invocations.get(), "Approval executes without a poll");
            assertFalse(Boolean.TRUE.equals(McpToolset.operationResult(
                    broker, owner, "ssh_operation_status", args).isError()));
            assertEquals(1, invocations.get());
            assertEquals("completed", request.snapshot().get("status"));
            assertEquals(1, ((Map<?,?>)request.snapshot().get("result")).get("invocation"));
        }
    }

    @Test
    void approvedWorkRunsOnceWithoutPollingAndPollsNeverBlockOnIt() throws Exception {
        var started = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var runs = new java.util.concurrent.atomic.AtomicInteger();
        try (var broker = new SshAuthenticationBroker(java.time.Duration.ofSeconds(10))) {
            var request = broker.startShellWithResult("owner", "test.invalid", 22, "dev", "key", null, interaction -> {
                interaction.request("command-password", List.of("Approve"));
                return () -> {
                    runs.incrementAndGet();
                    started.countDown();
                    try { assertTrue(release.await(5, java.util.concurrent.TimeUnit.SECONDS)); }
                    catch (InterruptedException interrupted) { throw new IllegalStateException(interrupted); }
                    return Map.of("exitCode", 0);
                };
            });
            assertEquals("pending_approval", request.initialSnapshot().get("status"));
            assertTrue(request.answer(request.interactiveChallenge().challengeId(), List.of("yes")));
            assertTrue(started.await(3, java.util.concurrent.TimeUnit.SECONDS));
            try {
                assertEquals("processing", request.snapshot().get("status"));
                assertFalse(request.snapshot().containsKey("result"));
            } finally { release.countDown(); }
            var result = AuthenticationWait.ready(request::snapshot);
            assertEquals("completed", result.get("status"));
            assertEquals(Map.of("exitCode", 0), result.get("result"));
            assertEquals(result.get("result"), request.snapshot().get("result"));
            assertEquals(1, runs.get());
        }
    }

    @Test
    void cancellationAndRejectionNeverRunDeferredWork() throws Exception {
        try (var broker = new SshAuthenticationBroker(java.time.Duration.ofSeconds(10))) {
            var runs = new java.util.concurrent.atomic.AtomicInteger();
            for (boolean cancel : List.of(true, false)) {
                var request = broker.startShellWithResult("owner", "test.invalid", 22, "dev", "key", null,
                        interaction -> {
                            var answer = interaction.request(IniCommandGate.APPROVAL, List.of("Approve", "Rule"));
                            if ("reject".equals(answer.getFirst())) throw new IllegalArgumentException();
                            return () -> Map.of("count", runs.incrementAndGet());
                        });
                var pending = request.initialSnapshot();
                assertEquals("pending_approval", pending.get("status"));
                var args = Map.of("operationId", pending.get("operationId"));
                var challenge = request.interactiveChallenge().challengeId();
                if (cancel) {
                    assertTrue(McpToolset.operationResult(broker, "other", "ssh_operation_cancel", args).isError());
                    assertTrue(request.awaiting());
                    McpToolset.operationResult(broker, "owner", "ssh_operation_cancel", args);
                } else {
                    assertTrue(request.answer(challenge, List.of("reject", "")));
                }
                var terminal = AuthenticationWait.ready(request::snapshot);
                assertEquals(cancel ? "cancelled" : "rejected", terminal.get("status"));
                assertFalse(request.answer(challenge, List.of("once", "")));
                assertFalse(request.snapshot().containsKey("result"));
                assertEquals(0, runs.get());
            }
        }
    }

    @Test
    void invalidPolicyFailsClosed() throws Exception {
        var file = directory.resolve("policy.ini");
        assertThrows(java.io.IOException.class, () -> new IniCommandGate(IniCommandGate.Mode.strict, file));
        Files.writeString(file, """
                [deploy@prod.internal]
                inherit-default = true
                inherit-default = false
                """);
        assertThrows(IllegalArgumentException.class, () -> new IniCommandGate(IniCommandGate.Mode.strict, file));
    }

    @Test
    void bracketedIpv6HostRoundTrips() throws Exception {
        var file = directory.resolve("policy.ini");
        var target = context("ops", "2001:db8::10", 2222);
        var gate = new IniCommandGate(IniCommandGate.Mode.interactive, file);
        assertTrue(gate.approve(target, List.of("uptime"), List.of("exact", "")));
        assertTrue(check(new IniCommandGate(IniCommandGate.Mode.strict, file), target, "uptime").isEmpty());
    }

    private static Optional<String> check(IniCommandGate gate, ExecutionContext context, String command)
            throws ToolPermissionDenied {
        return gate.verify(StandardGatedTool.SHELL_EXEC, Map.of("cmd", command), Optional.of(context));
    }

    private static ExecutionContext context(String user, String host, int port) {
        return new ExecutionContext("shell", "ssh", host, port, user, null, List.of(), true);
    }
}
