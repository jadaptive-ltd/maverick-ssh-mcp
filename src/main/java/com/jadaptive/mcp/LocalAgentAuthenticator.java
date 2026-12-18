package com.jadaptive.mcp;

import com.sshtools.agent.client.SshAgentClient;
import com.sshtools.client.PublicKeyAuthenticator;
import com.sshtools.common.publickey.SignatureGenerator;
import com.sshtools.common.ssh.components.SshKeyPair;
import com.sshtools.common.ssh.components.SshPublicKey;
import java.io.IOException;
import java.util.function.Consumer;

/** Tries one agent identity to keep server authentication attempt counts bounded. */
final class LocalAgentAuthenticator extends PublicKeyAuthenticator implements AutoCloseable {
    private SshAgentClient agent;
    private SshPublicKey key;
    private boolean attempted;
    private final Consumer<SshPublicKey> keyObserver;

    LocalAgentAuthenticator() {
        this(ignored -> {});
    }

    LocalAgentAuthenticator(Consumer<SshPublicKey> keyObserver) {
        this.keyObserver = keyObserver;
    }

    boolean available() {
        if (System.getenv("SSH_AUTH_SOCK") == null) return false;
        try {
            agent = SshAgentClient.connectOpenSSHAgent("maverick-ssh-mcp");
            key = agent.getPublicKeys().stream().sorted(java.util.Comparator.comparing(
                    com.sshtools.common.publickey.SshKeyUtils::getFingerprint)).findFirst().orElse(null);
            return key != null;
        } catch (com.sshtools.agent.exceptions.AgentNotAvailableException | IOException exception) {
            return false;
        }
    }

    @Override
    protected SshPublicKey getNextKey() {
        if (attempted) return null;
        attempted = true;
        keyObserver.accept(key);
        return key;
    }

    @Override
    protected boolean hasCredentialsRemaining() {
        return !attempted;
    }

    @Override
    protected SshKeyPair getAuthenticatingKey() {
        return SshKeyPair.getKeyPair(null, key);
    }

    @Override
    protected SignatureGenerator getSignatureGenerator() {
        return agent;
    }

    @Override
    public void close() {
        if (agent != null) agent.close();
    }
}
