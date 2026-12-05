package com.jadaptive.mcp;

/** Resolves an authorised SSH destination before the client opens a connection. */
@FunctionalInterface
public interface SshConnectionGate {
    Target authorize(String host, Integer port, String username) throws ToolPermissionDenied;

    /** Whether to expose tools that open arbitrary sockets or transfer local files. */
    default boolean allowsUnmanagedIo() {
        return true;
    }

    record Target(String host, int port, String password, String privateKey, String passphrase) {
        @Override
        public String toString() {
            return "SSH target " + host + ":" + port;
        }
    }
}
