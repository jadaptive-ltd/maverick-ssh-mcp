package com.jadaptive.mcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class ManagedSecretTools {
    static final String UNAVAILABLE = "Managed secrets are unavailable on this node.";

    record Selection(ManagedSecrets vault, String account, Map<String, String> values,
            List<ManagedSecrets.Resolved> resolved, List<String> names, boolean ask) {
        List<String> bindings() {
            var result = new ArrayList<String>();
            for (String key : values.keySet()) result.add(key + "=" + names.get(result.size()));
            return List.copyOf(result);
        }
        @Override public String toString() { return "Selection" + bindings(); }
    }

    private ManagedSecretTools() {}

    private record Target(String account, String host, int port, String username, String fingerprint) {}

    private static Target target(HandleRegistry registry, Map<String, Object> args) throws Exception {
        String id = text(args.get("sshHandle"));
        var ssh = registry.ssh(id).orElseThrow();
        if (!ssh.isAuthenticated()) throw new IllegalStateException("SSH session unavailable");
        String login = ssh.getContext().getUsername();
        String account = ManagedSecrets.account(login, ssh.getHost(), ssh.getPort());
        return new Target(account, ssh.getHost(), ssh.getPort(), login,
                ssh.getConnection().getHostKey().getFingerprint());
    }

    private static String scope(Target target, Map<String,Object> args) {
        return switch (text(args.getOrDefault("scope", "account"))) {
            case "account" -> target.account();
            case "global" -> "";
            default -> throw new IllegalArgumentException("Unknown secret scope");
        };
    }

    static Map<String, Object> list(ManagedSecrets vault, HandleRegistry registry, Map<String,Object> args) throws Exception {
        if (vault == null) throw new IllegalStateException(UNAVAILABLE);
        if (!args.keySet().equals(java.util.Set.of("sshHandle"))) throw new IllegalArgumentException();
        String account = target(registry, args).account();
        var effective = new java.util.TreeMap<String,ManagedSecrets.Entry>();
        for (var entry : vault.list()) {
            if (entry.account().isEmpty()) effective.putIfAbsent(entry.name(), entry);
            else if (entry.account().equals(account)) effective.put(entry.name(), entry);
        }
        return Map.of("entries", effective.values().stream().map(ManagedSecretTools::metadata).toList());
    }

    static SshAuthenticationBroker.Request create(ManagedSecrets vault, SshAuthenticationBroker broker,
            HandleRegistry registry, String owner, InteractionProvider.Requester requester, Map<String, Object> args) throws Exception {
        require(vault, broker);
        if (!java.util.Set.of("sshHandle","scope","name","description").containsAll(args.keySet()))
            throw new IllegalArgumentException("Unexpected field");
        Target target = target(registry,args);
        String account = scope(target,args);
        String name = ManagedSecrets.validName(text(args.get("name")));
        if (vault.list().stream().anyMatch(e -> e.account().equals(account) && e.name().equals(name)))
            throw new IllegalStateException("Already exists");
        var entry = new ManagedSecrets.Entry(name, text(args.getOrDefault("description", "")), account, "ASK", true);
        return broker.startManagedSecret(owner, target.host(), target.port(), target.username(), target.fingerprint(),
                null, requester, interaction -> {
            if (account.isEmpty() && !"CREATE".equals(interaction.request("managed-secret-create-global",
                    List.of("Type CREATE to permit a node-wide secret named " + name + " for all SSH accounts.")).getFirst()))
                throw new IllegalArgumentException("Not confirmed");
            String value = interaction.request("managed-secret-create",
                    List.of("New secret " + name + " for " + (account.isEmpty() ? "all accounts" : account)
                    + ". Approval required on every use. Enter the value.")).getFirst();
            return () -> {
                try {
                    if (!vault.putIfAbsent(entry, value)) throw new IllegalStateException("Already exists");
                    return Map.of("entry", metadata(entry));
                } catch (Exception failure) { throw new IllegalStateException("Secret creation failed"); }
            };
        });
    }

    static SshAuthenticationBroker.Request delete(ManagedSecrets vault, SshAuthenticationBroker broker,
            HandleRegistry registry, String owner, InteractionProvider.Requester requester,
            Map<String, Object> args) throws Exception {
        require(vault, broker);
        if (!java.util.Set.of("sshHandle","scope","name").containsAll(args.keySet())) throw new IllegalArgumentException();
        Target target = target(registry,args);
        String account = scope(target,args);
        String name = ManagedSecrets.validName(text(args.get("name")));
        var selected = vault.resolve(account, name);
        if (selected == null || !selected.entry().account().equals(account)) throw new IllegalStateException("Secret unavailable");
        return broker.startManagedSecret(owner, target.host(), target.port(), target.username(), target.fingerprint(),
                null, requester, interaction -> {
            String answer = interaction.request("managed-secret-delete",
                    List.of("Type DELETE to permanently remove " + name + " from "
                            + (account.isEmpty() ? "node-global scope" : account) + ".")).getFirst();
            if (!"DELETE".equals(answer)) throw new IllegalArgumentException("Deletion not confirmed");
            return () -> {
                try {
                    vault.removeIfUnchanged(selected);
                    return Map.of("removed", true, "name", name, "account", account);
                } catch (Exception failure) { throw new IllegalStateException("Secret deletion failed"); }
            };
        });
    }

    static SshAuthenticationBroker.Request inject(ManagedSecrets vault, SshAuthenticationBroker broker,
            HandleRegistry registry, String owner, InteractionProvider.Requester requester,
            Map<String, Object> args) throws Exception {
        require(vault, broker);
        if (!java.util.Set.of("processHandle", "name", "eol").containsAll(args.keySet()))
            throw new IllegalArgumentException("Unexpected field");
        ManagedShellProcess process = registry.process(text(args.get("processHandle")));
        var context = registry.executionContext(args).orElse(null);
        if (process == null || context == null || context.identity() == null || context.sshHandle() == null
                || !context.privilegeChain().isEmpty()
                || !process.acceptsSecureInput())
            throw new IllegalStateException("Managed secret injection requires an eligible process without a privilege hop.");
        var ssh = registry.ssh(context.sshHandle()).orElse(null);
        if (ssh == null || !ssh.isAuthenticated()) throw new IllegalStateException("SSH session unavailable.");
        String account = ManagedSecrets.account(context.identity(), context.targetHost(), context.targetPort());
        String name = ManagedSecrets.validName(text(args.get("name")));
        ManagedSecrets.Resolved selected = permitted(vault.resolve(account, name));
        ShellInput.Eol eol = ShellInput.Eol.valueOf(text(args.getOrDefault("eol", "LF")));
        boolean ask = selected.entry().policy().equals("ASK");
        return broker.startManagedSecretInput(owner, context.targetHost(), context.targetPort(),
                context.identity(), ssh.getConnection().getHostKey().getFingerprint(), process, requester,
                interaction -> {
                    if (ask && !"APPROVE".equals(interaction.request("managed-secret-use",
                            List.of(approvalText(context, process.command(), List.of(name)))).getFirst()))
                        throw new IllegalArgumentException("Managed secret use was not approved");
                    return () -> {
                        try {
                            if (!vault.unchanged(account, name, selected))
                                throw new IllegalStateException();
                            process.deliver((SshAuthenticationBroker.Request) interaction, selected.value(), eol);
                            return Map.of("delivered", true, "name", name);
                        } catch (Exception failure) {
                            throw new IllegalStateException("Managed input delivery failed");
                        }
                    };
                });
    }

    static Selection selection(ManagedSecrets vault, ExecutionContext context, Map<String, Object> args)
            throws Exception {
        if (!args.containsKey("secrets")) return null;
        if (vault == null) throw new IllegalStateException(UNAVAILABLE);
        if (context == null || context.identity() == null || context.targetHost() == null
                || !context.privilegeChain().isEmpty())
            throw new IllegalArgumentException("Managed secrets require a verified direct SSH identity without privilege hops.");
        if (!(args.get("secrets") instanceof Map<?, ?> supplied) || supplied.isEmpty() || supplied.size() > 16)
            throw new IllegalArgumentException("secrets must contain between one and sixteen environment mappings.");
        String account = ManagedSecrets.account(context.identity(), context.targetHost(), context.targetPort());
        var values = new LinkedHashMap<String, String>();
        var resolved = new ArrayList<ManagedSecrets.Resolved>();
        var names = new ArrayList<String>();
        boolean ask = false;
        for (var entry : supplied.entrySet()) {
            if (!(entry.getKey() instanceof String environment) || !(entry.getValue() instanceof String secret)
                    || !ManagedSecrets.safeEnvironmentName(environment))
                throw new IllegalArgumentException("Invalid or reserved environment variable name.");
            String name = ManagedSecrets.validName(secret);
            ManagedSecrets.Resolved found = permitted(vault.resolve(account, name));
            values.put(environment, found.value());
            resolved.add(found);
            names.add(name);
            ask |= "ASK".equals(found.entry().policy());
        }
        return new Selection(vault, account, java.util.Collections.unmodifiableMap(values), List.copyOf(resolved),
                List.copyOf(names), ask);
    }

    static boolean unchanged(Selection selection) throws Exception {
        if (selection == null) return true;
        for (int index = 0; index < selection.names().size(); index++) {
            if (!selection.vault().unchanged(selection.account(), selection.names().get(index),
                    selection.resolved().get(index))) return false;
            var current = selection.vault().resolve(selection.account(), selection.names().get(index));
            if (!permittedForRecheck(current)) return false;
        }
        return true;
    }

    static String approvalText(ExecutionContext context, String command, List<String> names) {
        String target = context.identity() + "@" + context.targetHost().toLowerCase(java.util.Locale.ROOT)
                + ":" + context.targetPort();
        return "Use managed secrets: " + String.join(", ", names) + "\nTarget: " + target
                + "\nCommand: " + command + "\nType APPROVE to allow this exact use, or reject it.";
    }

    private static ManagedSecrets.Resolved permitted(ManagedSecrets.Resolved resolved) {
        if (resolved == null) throw new IllegalArgumentException("Managed secret not found.");
        if (!resolved.entry().enabled() || "DENY".equals(resolved.entry().policy()))
            throw new SecurityException("Managed secret use is disabled or denied.");
        return resolved;
    }

    private static boolean permittedForRecheck(ManagedSecrets.Resolved resolved) {
        return resolved != null && resolved.entry().enabled() && !"DENY".equals(resolved.entry().policy());
    }

    static Map<String, Object> metadata(ManagedSecrets.Entry entry) {
        return Map.of("name", entry.name(), "description", entry.description(), "account", entry.account(),
                "policy", entry.policy(), "enabled", entry.enabled());
    }

    private static String account(Map<String, Object> args) {
        return args.containsKey("account") ? ManagedSecrets.normalizeAccount(text(args.get("account"))) : "";
    }

    private static String text(Object value) {
        if (!(value instanceof String text)) throw new IllegalArgumentException("Expected a text value");
        return text;
    }

    private static void require(ManagedSecrets vault, SshAuthenticationBroker broker) {
        if (vault == null || broker == null) throw new IllegalStateException(UNAVAILABLE);
    }
}
