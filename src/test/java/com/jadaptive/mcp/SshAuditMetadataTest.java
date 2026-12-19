package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class SshAuditMetadataTest {
    @Test
    void formatsConnectionMetadataInRequiredOrderAndDirection() {
        assertEquals("""
                identifier: SSH-2.0-OpenSSH_9.7p1
                security: STRONG
                algorithm: ecdh-sha2-nistp256
                host key algorithm: ssh-ed25519
                server->client cipher: aes128-gcm@openssh.com MAC: <implicit> compression: none
                client->server cipher: aes128-gcm@openssh.com MAC: <implicit> compression: none""",
                SshAuditMetadata.connection("SSH-2.0-OpenSSH_9.7p1",
                        "STRONG", "ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-gcm@openssh.com", "<implicit>", "none",
                        "aes128-gcm@openssh.com", "<implicit>", "none"));
    }

    @Test
    void keepsRemoteIdentifierOnOnePrintableLine() {
        String context = SshAuditMetadata.connection("SSH-2.0-OpenSSH_9.7p1\r\n"
                        + "injected\u0000\u202e\u2028banner",
                "UNKNOWN", "kex", "host", "sc-cipher", "sc-mac", "none",
                "cs-cipher", "cs-mac", "none");

        assertEquals(6, context.lines().count());
        assertEquals("identifier: SSH-2.0-OpenSSH_9.7p1injectedbanner",
                context.lines().findFirst().orElseThrow());
        assertFalse(context.substring(0, context.indexOf('\n')).chars()
                .anyMatch(codePoint -> Character.isISOControl(codePoint)));
    }

    @Test
    void snapshotsDisconnectTotalsAndElapsedTime() {
        var bytesIn = new AtomicLong(12345);
        var bytesOut = new AtomicLong(67890);
        Instant connectedAt = Instant.parse("2026-12-19T15:00:00Z");
        var connection = new SshToolAudit.Connection("id", connectedAt, "source", "127.0.0.1",
                "Direct", "user@host:22", bytesIn::get, bytesOut::get);

        String context = SshAuditMetadata.disconnection(connection,
                connectedAt.plusSeconds(65).plusMillis(123));
        bytesIn.set(1);
        bytesOut.set(1);

        assertEquals("""
                input bytes: 12345
                output bytes: 67890
                connected for: 65.123 seconds""", context);
    }
}
