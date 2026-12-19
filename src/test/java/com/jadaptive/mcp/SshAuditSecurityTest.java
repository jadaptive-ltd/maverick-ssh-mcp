package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.lang.reflect.Proxy;

import org.junit.jupiter.api.Test;

import com.sshtools.client.SshClientContext;
import com.sshtools.common.ssh.SshConnection;
import com.sshtools.synergy.ssh.SshContext;

class SshAuditSecurityTest {
    @Test
    void ratesImplicitMacNegotiationFromActualContext() throws Exception {
        var connection = connection(new SshClientContext(),
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-gcm@openssh.com", "<implicit>",
                        "aes128-gcm@openssh.com", "<implicit>"));

        assertEquals("STRONG", SshAuditSecurity.level(connection));
    }

    @Test
    void ratesBothTrafficDirections() throws Exception {
        var context = new SshClientContext();
        assertEquals("WEAK", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "none", "<implicit>",
                        "aes256-gcm@openssh.com", "<implicit>"))));
        assertEquals("WEAK", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes256-gcm@openssh.com", "<implicit>",
                        "none", "<implicit>"))));
    }

    @Test
    void ratesExplicitMacsInBothDirections() throws Exception {
        var context = new SshClientContext();
        assertEquals("WEAK", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-gcm@openssh.com", "hmac-sha1",
                        "aes128-gcm@openssh.com", "hmac-sha2-512"))));
        assertEquals("WEAK", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-gcm@openssh.com", "hmac-sha2-512",
                        "aes128-gcm@openssh.com", "hmac-sha1"))));
        assertEquals("STRONG", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-gcm@openssh.com", "hmac-sha2-256",
                        "aes128-gcm@openssh.com", "hmac-sha2-512"))));
    }

    @Test
    void returnsUnknownWhenRequiredInformationCannotBeResolved() throws Exception {
        assertEquals("UNKNOWN", SshAuditSecurity.level(null));

        var context = new SshClientContext();
        assertEquals("UNKNOWN", SshAuditSecurity.level(connection(context,
                negotiated("unregistered-kex", "ssh-ed25519",
                        "aes128-ctr", "<implicit>", "aes128-ctr", "<implicit>"))));
        assertEquals("UNKNOWN", SshAuditSecurity.level(connection(context,
                negotiated("ecdh-sha2-nistp256", "ssh-ed25519",
                        "aes128-ctr", null, "aes128-ctr", "<implicit>"))));

        SshConnection failing = (SshConnection) Proxy.newProxyInstance(
                SshAuditSecurityTest.class.getClassLoader(),
                new Class<?>[] { SshConnection.class },
                (proxy, method, args) -> {
                    throw new IllegalStateException("context unavailable");
                });
        assertEquals("UNKNOWN", SshAuditSecurity.level(failing));
    }

    private static SshConnection connection(SshContext context, Negotiated negotiated) {
        return (SshConnection) Proxy.newProxyInstance(SshAuditSecurityTest.class.getClassLoader(),
                new Class<?>[] { SshConnection.class }, (proxy, method, args) -> switch (method.getName()) {
                    case "getContext" -> context;
                    case "getKeyExchangeInUse" -> negotiated.keyExchange();
                    case "getHostKeyInUse" -> negotiated.hostKey();
                    case "getCipherInUseCS" -> negotiated.clientServerCipher();
                    case "getMacInUseCS" -> negotiated.clientServerMac();
                    case "getCipherInUseSC" -> negotiated.serverClientCipher();
                    case "getMacInUseSC" -> negotiated.serverClientMac();
                    case "toString" -> "SshConnection test proxy";
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    private static Negotiated negotiated(String keyExchange, String hostKey,
            String clientServerCipher, String clientServerMac,
            String serverClientCipher, String serverClientMac) {
        return new Negotiated(keyExchange, hostKey, clientServerCipher, clientServerMac,
                serverClientCipher, serverClientMac);
    }

    private record Negotiated(String keyExchange, String hostKey,
            String clientServerCipher, String clientServerMac,
            String serverClientCipher, String serverClientMac) {}
}
