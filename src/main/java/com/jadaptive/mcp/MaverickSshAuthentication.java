package com.jadaptive.mcp;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import com.sshteam.lib.hsm.SshTeamsCertificateAuthenticator;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.client.KeyboardInteractiveAuthenticator;
import com.sshtools.client.KeyboardInteractiveCallback;
import com.sshtools.client.KeyboardInteractivePrompt;
import com.sshtools.client.KeyboardInteractivePromptCompletor;
import com.sshtools.client.PrivateKeyFileAuthenticator;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.common.knownhosts.KnownHostsFile;
import com.sshtools.common.ssh.SshConnection;
import com.sshtools.common.ssh.components.SshPublicKey;

final class MaverickSshAuthentication {
    private static final class CredentialAttempt {
        private volatile boolean attempted;
        private volatile String fingerprint = "";

        void capture(SshPublicKey key) {
            if (key == null) return;
            attempted = true;
            try {
                fingerprint = SshAuditMetadata.fingerprint(key);
            } catch (Exception ignored) {
                // Fingerprinting is observational and must not affect authentication.
            }
        }

        void supplied() {
            attempted = true;
        }
    }

    private record Authenticator(String method, com.sshtools.client.ClientAuthenticator delegate,
            CredentialAttempt credential) {}

    private interface Provider {
        void configure(List<Authenticator> authenticators, SshAuthenticationBroker.Interaction interaction) throws Exception;
    }

    static SshClient connect(SshClientBuilder builder, String host, int port, SshConnectionGate.Target target,
            SshTeamsService teams, SshAuthenticationBroker.Interaction interaction, Integer idleTimeout)
            throws Exception {
        return connect(builder, host, port, target, teams, interaction, idleTimeout, null);
    }

    static SshClient connect(SshClientBuilder builder, String host, int port, SshConnectionGate.Target target,
            SshTeamsService teams, SshAuthenticationBroker.Interaction interaction, Integer idleTimeout,
            SshAuthenticationBroker.ConnectionAudit audit) throws Exception {
        com.sshtools.common.knownhosts.HostKeyVerification verification;
        if (target != null && target.trust() != null) {
            verification = target.trust().verifier((algorithm, fingerprint) ->
                    interaction != null && interaction.approveAccount(algorithm, fingerprint),
                    audit == null ? null : audit.actor());
        } else {
            String knownHostsPath = System.getProperty("maverick.auth.known-hosts");
            var knownHosts = new InteractiveHostKeys(
                    knownHostsPath == null ? KnownHostsFile.defaultKnownHostsFile() : Path.of(knownHostsPath),
                    host, port, interaction);
            verification = (ignored, key) -> knownHosts.verify(key);
        }
        builder.onConfigure(context -> {
            context.setPreferKeyboardInteractiveOverPassword(false);
            if (interaction != null) context.setIdleAuthenticationTimeoutSeconds(300);
            if (idleTimeout != null) context.setIdleConnectionTimeoutSeconds(idleTimeout);
            context.setHostKeyVerification(verification);
        });
        var sshConfig = LocalSshConfig.read(host);
        var providers = java.util.Map.<String, Provider>of(
                "teams", (client, human) -> {
                    if (teams.isRegistered(null)) {
                        var credential = new CredentialAttempt();
                        client.add(new Authenticator("ssh-teams", new SshTeamsCertificateAuthenticator(
                                teams, null, false, null, null, credential::capture), credential));
                    }
                },
                "publickey", (client, human) -> configureKey(client, sshConfig, target, human),
                "agent", (client, human) -> {
                    if (!sshConfig.identitiesOnly()) {
                        var credential = new CredentialAttempt();
                        client.add(new Authenticator("agent",
                                new LocalAgentAuthenticator(credential::capture), credential));
                    }
                },
                "password", (client, human) -> {
                    var credential = new CredentialAttempt();
                    if (target != null && target.password() != null) {
                        credential.supplied();
                        client.add(new Authenticator("password",
                                com.sshtools.client.PasswordAuthenticator.forPassword(target.password()), credential));
                    } else if (human != null) client.add(new Authenticator("password",
                            com.sshtools.client.PasswordAuthenticator.of(new com.sshtools.client.PasswordAuthenticator.PasswordPrompt() {
                        @Override
                        public String get() {
                            String password = ask(human, "password", "Password:");
                            credential.supplied();
                            return password;
                        }

                        @Override
                        public void completed(boolean success, String user, com.sshtools.client.ClientAuthenticator auth) {}
                    }), credential));
                },
                "keyboard-interactive", (client, human) -> {
                    if (human != null) {
                        var credential = new CredentialAttempt();
                        client.add(new Authenticator("keyboard-interactive",
                                new KeyboardInteractiveAuthenticator(keyboard(human, credential)), credential));
                    }
                });
        String configured = System.getenv().getOrDefault("MAVERICK_SSH_AUTH_METHODS", "teams,agent,publickey,password,keyboard-interactive");
        var authenticators = new java.util.ArrayList<Authenticator>();
        List<String> permitted = Arrays.stream(configured.split(",")).map(String::strip).distinct().toList();
        if (!providers.keySet().containsAll(permitted)) throw new IllegalArgumentException("Unknown SSH authentication provider");
        for (String name : sshConfig.order(permitted)) {
            Provider provider = providers.get(name);
            provider.configure(authenticators, interaction);
        }
        SshClient client = builder.build();
        if (audit != null) {
            try {
                audit.connected(client);
            } catch (RuntimeException ignored) {
                // Audit reporting must not change the connection result.
            }
        }
        Duration timeout = interaction == null ? Duration.ofSeconds(30) : Duration.ofHours(1);
        try {
            if (interaction != null && target != null && target.trust() != null)
                interaction.verifiedHost(client.getHostKey().getFingerprint());
            if (interaction != null) interaction.connection(client.getConnection());
            for (var authentication : authenticators) {
                if (!client.isConnected() || client.isAuthenticated()) break;
                var authenticator = authentication.delegate();
                if (authenticator instanceof LocalAgentAuthenticator agent && !agent.available()) continue;
                boolean accepted = false;
                try {
                    accepted = client.authenticate(timeout, authenticator).success();
                } finally {
                    var credential = authentication.credential();
                    if (credential.attempted) {
                        if (audit != null) {
                            try {
                                audit.authentication(authentication.method(), accepted, credential.fingerprint);
                            } catch (RuntimeException ignored) {
                                // Audit reporting must not change the authentication result.
                            }
                        }
                        if (interaction != null && (authenticator instanceof com.sshtools.client.PasswordAuthenticator
                                || authenticator instanceof com.sshtools.client.PrivateKeyFileAuthenticator)) {
                            interaction.credentialResult(accepted);
                        }
                    }
                    if (credential.attempted && "ssh-teams".equals(authentication.method()) && accepted) {
                        SshServerAccess.markSshTeams(client);
                    }
                }
            }
            return client;
        } catch (Exception exception) {
            client.close();
            throw exception;
        } finally {
            authenticators.forEach(authentication -> {
                if (authentication.delegate() instanceof LocalAgentAuthenticator agent) agent.close();
            });
        }
    }

    private static void configureKey(List<Authenticator> authenticators, LocalSshConfig config, SshConnectionGate.Target target,
            SshAuthenticationBroker.Interaction interaction) throws Exception {
        if (target != null && target.privateKey() != null) {
            byte[] key = target.privateKey().getBytes(StandardCharsets.UTF_8);
            try {
                var credential = new CredentialAttempt();
                var pair = com.sshtools.common.publickey.SshPrivateKeyFileFactory.parse(key)
                        .toKeyPair(target.passphrase());
                authenticators.add(new Authenticator("publickey", new com.sshtools.client.KeyPairAuthenticator(pair) {
                    @Override
                    protected com.sshtools.common.ssh.components.SshPublicKey getNextKey() {
                        var key = super.getNextKey();
                        credential.capture(key);
                        return key;
                    }
                }, credential));
            } finally {
                Arrays.fill(key, (byte) 0);
            }
            return;
        }
        for (Path identity : config.identities()) {
            if (!Files.isRegularFile(identity)) continue;
            var key = com.sshtools.common.publickey.SshPrivateKeyFileFactory.parse(identity);
            if (key.isPassphraseProtected()) {
                if (interaction != null) {
                    var digest = java.security.MessageDigest.getInstance("SHA-256");
                    try (var input = new java.security.DigestInputStream(Files.newInputStream(identity), digest)) {
                        input.transferTo(java.io.OutputStream.nullOutputStream());
                    }
                    String keyId = java.util.HexFormat.of().formatHex(digest.digest());
                    var credential = new CredentialAttempt();
                    authenticators.add(new Authenticator("publickey",
                            new PrivateKeyFileAuthenticator(identity, info -> {
                        try {
                            return interaction.keyPassphrase(keyId, "Passphrase for " + identity.getFileName() + ":").getFirst();
                        } catch (Exception exception) {
                            throw new IllegalStateException("SSH authentication interaction ended");
                        }
                    }) {
                        @Override
                        protected com.sshtools.common.ssh.components.SshPublicKey getNextKey()
                                throws java.io.IOException {
                            var key = super.getNextKey();
                            credential.capture(key);
                            return key;
                        }
                    }, credential));
                }
            } else {
                var credential = new CredentialAttempt();
                authenticators.add(new Authenticator("publickey",
                        new com.sshtools.client.KeyPairAuthenticator(key.toKeyPair(null)) {
                            @Override
                            protected com.sshtools.common.ssh.components.SshPublicKey getNextKey() {
                                var publicKey = super.getNextKey();
                                credential.capture(publicKey);
                                return publicKey;
                            }
                        }, credential));
            }
            return;
        }
    }

    private static String ask(SshAuthenticationBroker.Interaction human, String method, String prompt) {
        try {
            return human.request(method, List.of(prompt)).getFirst();
        } catch (Exception exception) {
            throw new IllegalStateException("SSH authentication interaction ended");
        }
    }

    private static KeyboardInteractiveCallback keyboard(SshAuthenticationBroker.Interaction human,
            CredentialAttempt credential) {
        return new KeyboardInteractiveCallback() {
            @Override
            public void init(SshConnection connection) {}

            @Override
            public void showPrompts(String name, String instruction, KeyboardInteractivePrompt[] prompts,
                    KeyboardInteractivePromptCompletor completion) {
                try {
                    if (prompts.length > 0) {
                        var values = human.request("keyboard-interactive",
                                Arrays.stream(prompts).map(KeyboardInteractivePrompt::getPrompt).toList());
                        credential.supplied();
                        for (int i = 0; i < prompts.length; i++) prompts[i].setResponse(values.get(i));
                    }
                    completion.complete();
                } catch (Exception exception) {
                    completion.cancel();
                }
            }
        };
    }
}
