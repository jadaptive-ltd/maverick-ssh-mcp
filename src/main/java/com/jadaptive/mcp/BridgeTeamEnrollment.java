package com.jadaptive.mcp;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import com.sshteam.lib.hsm.SshTeamsService;

/** One registry per bridge runtime. Never return the OAuth device code to the MCP client. */
final class BridgeTeamEnrollment {
    private record Pending(SshTeamsService.Enrollment enrollment, Instant expires) {}
    private final Map<String, Pending> registrations = new HashMap<>();

    synchronized Map<String, String> start(SshTeamsService.Enrollment enrollment) {
        var now = Instant.now();
        registrations.values().removeIf(p -> !now.isBefore(p.expires()));
        if (registrations.size() >= 32) throw new IllegalStateException("Too many pending approvals");
        var id = UUID.randomUUID().toString();
        registrations.put(id, new Pending(enrollment, now.plusSeconds(600)));
        return Map.of("status", "authorization_pending", "registrationId", id,
                "verificationUri", enrollment.verificationUri(),
                "message", "Show the approval link to the user. After approval call sshteam_register_poll with registrationId.");
    }

    Map<String, String> poll(String id) throws Exception {
        Pending pending;
        synchronized (this) {
            pending = registrations.get(id);
            if (pending == null || !Instant.now().isBefore(pending.expires())) {
                registrations.remove(id);
                throw new IllegalArgumentException("Unknown or expired registration");
            }
        }
        String status = pending.enrollment().poll();
        if (!"authorization_pending".equals(status)) {
            synchronized (this) {
                registrations.remove(id);
            }
        }
        return Map.of("status", status);
    }
}
