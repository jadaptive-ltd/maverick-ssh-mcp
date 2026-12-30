package com.jadaptive.mcp;

/** Resolves an authorised SSH destination before the client opens a connection. */
@FunctionalInterface
public interface SshConnectionGate {
    /** A null username asks for a unique saved identity. Never default to the OS user. */
    Target authorize(String host, Integer port, String username) throws ToolPermissionDenied;

    /** Recheck after authentication, before exposing the connection to a caller. */
    default void authenticated(Target target, com.sshtools.client.SshClient client) throws Exception {}

    /** Whether to expose tools that open arbitrary sockets or transfer local files. */
    default boolean allowsUnmanagedIo() {
        return true;
    }

    @FunctionalInterface
    interface Approval {
        boolean approve(String algorithm, String fingerprint) throws Exception;
    }

    @FunctionalInterface
    interface Trust {
        com.sshtools.common.knownhosts.HostKeyVerification verifier(Approval approval);
        default com.sshtools.common.knownhosts.HostKeyVerification verifier(
                Approval approval, SshToolAudit.Actor actor) {
            return verifier(approval);
        }
    }

    record Target(String host, int port, String password, String privateKey, String passphrase, Trust trust,
            String username) {
        public Target(String host, int port, String password, String privateKey, String passphrase, Trust trust) {
            this(host, port, password, privateKey, passphrase, trust, null);
        }
        public Target(String host, int port, String password, String privateKey, String passphrase) {
            this(host, port, password, privateKey, passphrase, null);
        }
        @Override
        public String toString() {
            return "SSH target " + host + ":" + port;
        }
    }
}
