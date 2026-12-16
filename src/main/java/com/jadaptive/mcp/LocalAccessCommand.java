package com.jadaptive.mcp;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.ParentCommand;
import picocli.CommandLine.Spec;
import picocli.CommandLine.Model.CommandSpec;
import tools.jackson.databind.ObjectMapper;

@Command(name = "access", mixinStandardHelpOptions = true,
        description = "Manage local SSH accounts and direct MCP tokens")
final class LocalAccessCommand implements Callable<Integer> {
    enum Action { accounts, add_account, remove_account, tokens, create_token, rotate_token, revoke_token }

    @ParentCommand MaverickMcpApplication parent;
    @Spec CommandSpec spec;
    @Parameters(index = "0", description = "Operation: ${COMPLETION-CANDIDATES}") Action action;
    @Option(names = "--alias") String alias;
    @Option(names = "--host") String host;
    @Option(names = "--port", defaultValue = "22") int port;
    @Option(names = "--username") String username;
    @Option(names = "--password", description = "Read an SSH password from the terminal") boolean password;
    @Option(names = "--key-file", description = "Read and encrypt this SSH private key") Path keyFile;
    @Option(names = "--passphrase", description = "Read the SSH key passphrase from the terminal") boolean passphrase;
    @Option(names = "--name") String name;
    @Option(names = "--days", defaultValue = "90") int days;
    @Option(names = "--grant", description = "Allowed username@alias (repeat for each account)") List<String> grants = List.of();
    @Option(names = "--id") String id;

    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public Integer call() throws Exception {
        var store = parent.localAccessStore();
        var servers = new SshServerAccess(store);
        var tokens = new DirectMcpTokens(store, servers);
        var out = spec.commandLine().getOut();
        switch (action) {
            case accounts -> out.println(mapper.writeValueAsString(servers.list()));
            case add_account -> add(servers);
            case remove_account -> servers.remove(require(alias, "--alias"), require(username, "--username"));
            case tokens -> {
                out.println(tokenSummary(mapper, servers, tokens));
            }
            case create_token -> {
                var request = mapper.createObjectNode().put("name", require(name, "--name")).put("days", days);
                var selected = request.putArray("grants");
                var available = servers.list();
                for (String grant : grants) {
                    int split = grant.lastIndexOf('@');
                    if (split <= 0 || split == grant.length() - 1) {
                        throw new IllegalArgumentException("Use --grant username@alias.");
                    }
                    var account = available.stream().filter(value ->
                            value.get("alias").toString().equalsIgnoreCase(grant.substring(split + 1))
                            && value.get("username").equals(grant.substring(0, split))).findFirst()
                            .orElseThrow(() -> new IllegalArgumentException("Unknown SSH account: " + grant));
                    selected.add(account.get("id").toString());
                }
                out.println(tokens.create(request));
            }
            case rotate_token -> out.println(tokens.rotate(require(id, "--id")));
            case revoke_token -> tokens.revoke(require(id, "--id"));
        }
        return 0;
    }

    static String tokenSummary(ObjectMapper mapper, SshServerAccess servers, DirectMcpTokens tokens)
            throws Exception {
        var labels = new java.util.HashMap<String, String>();
        for (var account : servers.list()) {
            labels.put(account.get("id").toString(), account.get("username") + "@" + account.get("alias"));
        }
        var summary = mapper.createArrayNode();
        for (var token : tokens.list()) {
            var row = (tools.jackson.databind.node.ObjectNode) mapper.valueToTree(token);
            var allowed = row.putArray("allowedAccounts");
            for (var grant : row.path("grants")) {
                allowed.add(labels.getOrDefault(grant.asText(), "Removed SSH account"));
            }
            summary.add(row);
        }
        return mapper.writeValueAsString(summary);
    }

    private void add(SshServerAccess servers) throws Exception {
        var request = mapper.createObjectNode().put("alias", require(alias, "--alias"))
                .put("host", require(host, "--host")).put("port", port)
                .put("username", require(username, "--username"));
        if (password) request.put("password", readSecret("SSH password: "));
        if (keyFile != null) {
            try (var input = Files.newInputStream(keyFile)) {
                byte[] data = input.readNBytes(65_537);
                try {
                    if (data.length > 65_536) throw new IllegalArgumentException("Private key is too large.");
                    request.put("privateKey", new String(data, java.nio.charset.StandardCharsets.UTF_8));
                } finally {
                    Arrays.fill(data, (byte) 0);
                }
            }
        }
        if (passphrase) request.put("passphrase", readSecret("SSH key passphrase: "));
        servers.add(request);
    }

    private static String readSecret(String prompt) {
        var console = System.console();
        if (console == null) throw new IllegalArgumentException("An interactive terminal is required to enter a secret.");
        char[] value = console.readPassword("%s", prompt);
        if (value == null) throw new IllegalArgumentException("Secret entry cancelled.");
        try {
            return new String(value);
        } finally {
            Arrays.fill(value, (char) 0);
        }
    }

    private static String require(String value, String option) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException(option + " is required.");
        return value;
    }
}
