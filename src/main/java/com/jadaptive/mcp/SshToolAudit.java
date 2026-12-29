package com.jadaptive.mcp;

import java.time.Instant;

/**
 * An SSH operation observed at the MCP boundary. Output and authentication data are excluded.
 * Connection attempts have one terminal {@code ssh_connect} event, emitted after key exchange
 * succeeds or when the pre-authentication handshake becomes terminally unsuccessful.
 */
public record SshToolAudit(
        Instant time, String source, String sourceIp, String transport,
        String event, String context, String target, String status, Integer exitCode, Actor actor,
        String executionId) {
    public SshToolAudit(Instant time, String source, String sourceIp, String transport,
            String event, String context, String target, String status, Integer exitCode, Actor actor) {
        this(time, source, sourceIp, transport, event, context, target, status, exitCode, actor, null);
    }

    public SshToolAudit(Instant time, String source, String sourceIp, String transport,
            String event, String context, String target, String status, Integer exitCode) {
        this(time, source, sourceIp, transport, event, context, target, status, exitCode, null);
    }

    public record Actor(String id, String name, String email, String registeredClient) {
        public Actor(String id, String name, String email) {
            this(id, name, email, "");
        }
        static Actor decode(String wire) {
            if (wire.length() > 4096) throw new IllegalArgumentException();
            String[] parts = wire.split("[.]", -1);
            if (parts.length != 3 || parts[0].isEmpty()) throw new IllegalArgumentException();
            for (int i = 0; i < parts.length; i++) {
                parts[i] = new String(java.util.Base64.getUrlDecoder().decode(parts[i]),
                        java.nio.charset.StandardCharsets.UTF_8).replaceAll("\\p{Cntrl}", "");
            }
            return new Actor(parts[0], parts[1], parts[2]);
        }
    }

    /** Lifecycle callbacks carry live SSH transport counters, including protocol overhead. */
    public interface Listener extends java.util.function.Consumer<SshToolAudit> {
        void connected(Connection connection);
        void disconnected(Connection connection);
    }

    public record Connection(String id, Instant connectedAt, String source, String sourceIp,
            String transport, String target, java.util.function.LongSupplier bytesIn,
            java.util.function.LongSupplier bytesOut) {
    }
}
