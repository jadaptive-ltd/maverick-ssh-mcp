package com.jadaptive.mcp;

import java.time.Instant;

/**
 * An SSH operation observed at the MCP boundary. Output and authentication data are excluded.
 * Connection attempts have one terminal {@code ssh_connect} event, emitted after key exchange
 * succeeds or when the pre-authentication handshake becomes terminally unsuccessful.
 */
public record SshToolAudit(
        Instant time, String source, String sourceIp, String transport,
        String event, String context, String target, String status, Integer exitCode) {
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
