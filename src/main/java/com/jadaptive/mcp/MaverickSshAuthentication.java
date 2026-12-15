package com.jadaptive.mcp;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import com.sshteam.lib.hsm.SshTeamsCertificateAuthenticator;
import com.sshteam.lib.hsm.SshTeamsService;
import com.sshtools.client.KeyboardInteractiveAuthenticator;
import com.sshtools.client.KeyboardInteractiveCallback;
import com.sshtools.client.KeyboardInteractivePrompt;
import com.sshtools.client.KeyboardInteractivePromptCompletor;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.common.knownhosts.KnownHostsFile;
import com.sshtools.common.ssh.SshConnection;

final class MaverickSshAuthentication {
    private interface Provider {
        void configure(List<com.sshtools.client.ClientAuthenticator> authenticators, SshAuthenticationBroker.Interaction interaction) throws Exception;
    }

    static SshClient connect(SshClientBuilder builder, String host, int port, SshConnectionGate.Target target,
            SshTeamsService teams, SshAuthenticationBroker.Interaction interaction, Integer idleTimeout) throws Exception {
        String knownHostsPath = System.getProperty("maverick.auth.known-hosts");
        var knownHosts = new InteractiveHostKeys(
                knownHostsPath == null ? KnownHostsFile.defaultKnownHostsFile() : Path.of(knownHostsPath),
                host, port, interaction);
        builder.onConfigure(context -> {
            context.setPreferKeyboardInteractiveOverPassword(false);
            if (idleTimeout != null) context.setIdleConnectionTimeoutSeconds(idleTimeout);
            context.setHostKeyVerification((ignored, key) -> knownHosts.verify(key));
        });
        var sshConfig = LocalSshConfig.read(host);
        var providers = java.util.Map.<String, Provider>of(
                "teams", (client, human) -> {
                    if (teams.isRegistered(null)) {
                        client.add(new SshTeamsCertificateAuthenticator(teams, null, false, null, null));
                    }
                },
                "publickey", (client, human) -> configureKey(client, sshConfig, target, human),
                "agent", (client, human) -> {
                    if (!sshConfig.identitiesOnly()) client.add(new LocalAgentAuthenticator());
                },
                "password", (client, human) -> {
                    if (target != null && target.password() != null) client.add(com.sshtools.client.PasswordAuthenticator.forPassword(target.password()));
                    else if (human != null) client.add(com.sshtools.client.PasswordAuthenticator.of(new com.sshtools.client.PasswordAuthenticator.PasswordPrompt() {
                        @Override
                        public String get() {
                            return ask(human, "password", "Password:");
                        }

                        @Override
                        public void completed(boolean success, String user, com.sshtools.client.ClientAuthenticator auth) {}
                    }));
                },
                "keyboard-interactive", (client, human) -> {
                    if (human != null) client.add(new KeyboardInteractiveAuthenticator(keyboard(human)));
                });
        String configured = System.getenv().getOrDefault("MAVERICK_SSH_AUTH_METHODS", "teams,agent,publickey,password,keyboard-interactive");
        var authenticators = new java.util.ArrayList<com.sshtools.client.ClientAuthenticator>();
        List<String> permitted = Arrays.stream(configured.split(",")).map(String::strip).distinct().toList();
        if (!providers.keySet().containsAll(permitted)) throw new IllegalArgumentException("Unknown SSH authentication provider");
        for (String name : sshConfig.order(permitted)) {
            Provider provider = providers.get(name);
            provider.configure(authenticators, interaction);
        }
        SshClient client = builder.build();
        try {
            if (interaction != null) interaction.connection(client.getConnection());
            for (var authenticator : authenticators) {
                if (!client.isConnected() || client.isAuthenticated()) break;
                var supported = client.getAuthenticationMethods();
                if (supported != null && !supported.isEmpty() && !supported.contains(authenticator.getName())) continue;
                if (authenticator instanceof LocalAgentAuthenticator agent && !agent.available()) continue;
                boolean accepted = client.authenticate(authenticator, interaction == null ? 30_000 : 3_600_000);
                if (interaction != null && (authenticator instanceof com.sshtools.client.PasswordAuthenticator
                        || authenticator instanceof com.sshtools.client.PrivateKeyFileAuthenticator)) {
                    interaction.credentialResult(accepted);
                }
            }
            return client;
        } catch (Exception exception) {
            client.close();
            throw exception;
        } finally {
            authenticators.forEach(authenticator -> {
                if (authenticator instanceof LocalAgentAuthenticator agent) agent.close();
            });
        }
    }

    private static void configureKey(List<com.sshtools.client.ClientAuthenticator> authenticators, LocalSshConfig config, SshConnectionGate.Target target,
            SshAuthenticationBroker.Interaction interaction) throws Exception {
        if (target != null && target.privateKey() != null) {
            byte[] key = target.privateKey().getBytes(StandardCharsets.UTF_8);
            try {
                authenticators.add(new com.sshtools.client.KeyPairAuthenticator(
                        com.sshtools.common.publickey.SshPrivateKeyFileFactory.parse(key).toKeyPair(target.passphrase())));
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
                    authenticators.add(new com.sshtools.client.PrivateKeyFileAuthenticator(identity, info -> {
                        try {
                            return interaction.keyPassphrase(keyId, "Passphrase for " + identity.getFileName() + ":").getFirst();
                        } catch (Exception exception) {
                            throw new IllegalStateException("SSH authentication interaction ended");
                        }
                    }));
                }
            } else {
                authenticators.add(new com.sshtools.client.KeyPairAuthenticator(key.toKeyPair(null)));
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

    private static KeyboardInteractiveCallback keyboard(SshAuthenticationBroker.Interaction human) {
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
