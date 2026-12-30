package com.jadaptive.mcp;

import java.nio.file.Path;
import java.util.concurrent.Callable;

import com.jadaptive.mcp.McpRuntime.Mode;
import com.sshteam.lib.hsm.SshTeamsDeviceStore;
import com.sshteam.lib.hsm.SshTeamsService;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.IVersionProvider;
import picocli.CommandLine.Option;

@Command(name = "maverick-mcp", mixinStandardHelpOptions = true, description = "Maverick Synergy MCP server", versionProvider = MaverickMcpApplication.Version.class, subcommands = LocalAccessCommand.class)
public class MaverickMcpApplication implements Callable<Integer> {

    @Option(names = "--mode", defaultValue = "stdio", description = "Transport mode: ${COMPLETION-CANDIDATES}")
    private ModeOption mode;

    @CommandLine.Mixin
    private SecureRelayOptions relay = new SecureRelayOptions();

    @Option(names = "--host", defaultValue = "0.0.0.0", description = "HTTP bind host (HTTP mode)")
    private String host;

    @Option(names = "--port", defaultValue = "7693", description = "HTTP bind port (HTTP mode)")
    private int port;

    @Option(names = "--endpoint", defaultValue = "/mcp", description = "MCP HTTP endpoint path")
    private String endpoint;

    @Option(names = "--oauth-issuer", description = "Public OAuth issuer URL (default: request origin; env: MCP_OAUTH_ISSUER)")
    private String oauthIssuer;

    @Option(names = "--state-dir", description = "Persistent product state (default: ~/.maverick-ssh-mcp; env: MAVERICK_MCP_STATE_DIR)")
    private Path stateDirectory;

    private Path persistentDirectory() {
        return McpStorage.persistentDirectory(stateDirectory, oauthStateDirectory, accessStateDirectory);
    }

    @Option(names = "--oauth-state-dir", description = "OAuth client registration state directory (default: product state directory; env: MCP_OAUTH_STATE_DIR)")
    private Path oauthStateDirectory;

    @Option(names = "--access-state-dir", description = "Local SSH accounts and token state (env: MCP_ACCESS_STATE_DIR)")
    private Path accessStateDirectory;

    @Option(names = "--managed-access", negatable = true,
            description = "Require named direct tokens and SSH account grants in HTTP mode")
    private Boolean managedAccess;

    @Option(names = "--ssh-destination-policy",
            description = "SSH destinations: open, strict or localhost (default: open; env: MCP_SSH_DESTINATION_POLICY)")
    private String destinationPolicy;
    private SshConnectionGate embeddedDestinationGate;

    FileLocalAccessStore localAccessStore() throws java.io.IOException {
        String configured = System.getenv("MCP_ACCESS_STATE_DIR");
        Path directory = accessStateDirectory != null ? accessStateDirectory
                : configured != null && !configured.isBlank() ? Path.of(configured)
                : persistentDirectory().resolve("access");
        return new FileLocalAccessStore(directory);
    }

    @Option(names = "--destructive-policy", defaultValue = "prompt", description = "Delete-operation tool gate policy: prompt|allow")
    private String destructivePolicy;

    @Option(names = "--command-policy-mode", defaultValue = "open",
            description = "Command policy mode: open, interactive, or strict")
    private IniCommandGate.Mode commandPolicyMode;

    @Option(names = "--command-policy", description = "Path to the SSH command policy INI file")
    private Path commandPolicyFile;

    @Option(names = "--debug-requests", defaultValue = "false", description = "Log MCP tool requests to stderr")
    private boolean debugRequests;

    @Option(names = "--update-check", negatable = true,
            description = "Enable weekly version checks (default: true; env: MCP_UPDATE_CHECK)")
    private Boolean updateCheck;

    public static void main(String[] args) {
        if (args.length == 1 && "--check-json".equals(args[0])) {
            try {
                MaverickJsonCheck.run();
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            System.out.println("Maverick SSH MCP JSON checks passed");
            return;
        }
        if (args.length > 0 && args[0].equals("auth")) {
            LocalInteractionProvider.runCli(java.util.Arrays.copyOfRange(args, 1, args.length));
            return;
        }
        System.exit(run(args, null));
    }

    public static int run(String[] args, SshConnectionGate destinationGate) {
        var application = new MaverickMcpApplication();
        application.embeddedDestinationGate = destinationGate;
        return new CommandLine(application).execute(args);
    } 
    
    public final static class Version implements IVersionProvider {
    	@Override
    	public String[] getVersion() throws Exception {
            return new String[] {  BuildVersion.current() };
    	}	
    }

    @Override
    public Integer call() throws Exception {
        Mode runtimeMode = mode == ModeOption.http ? Mode.HTTP : Mode.STDIO;
        boolean requestDebugEnabled = debugRequests || isTrue(System.getenv("MCP_DEBUG_REQUESTS"));
        boolean updateChecksEnabled = updateCheck != null
                ? updateCheck
                : McpRuntime.updateChecksEnabled(System.getenv("MCP_UPDATE_CHECK"));

        if (relay.configure(persistentDirectory())) return 0;
        String legacyToken = System.getenv("MCP_TOKEN");
        boolean hasLegacyToken = legacyToken != null && !legacyToken.isBlank();
        boolean useManagedAccess = runtimeMode == Mode.HTTP && (managedAccess != null ? managedAccess : !hasLegacyToken);
        if (runtimeMode == Mode.HTTP && !useManagedAccess && !hasLegacyToken) {
            throw new IllegalArgumentException("Unmanaged HTTP mode requires MCP_TOKEN.");
        }

        Path persistentDirectory = persistentDirectory();
        ToolGate toolGate = commandPolicyMode == IniCommandGate.Mode.open
                ? SimpleToolGate.fromCli(destructivePolicy)
                : new IniCommandGate(commandPolicyMode, commandPolicyFile == null
                        ? persistentDirectory.resolve("command-policy.ini") : commandPolicyFile);
        var sshTeamService = new SshTeamsService(SshTeamsDeviceStore.forPath(persistentDirectory));
        Path oauthDirectory = oauthStateDirectory != null ? oauthStateDirectory
                : McpStorage.oauthDirectory(persistentDirectory);
        String configuredPolicy = destinationPolicy != null ? destinationPolicy
                : System.getenv().getOrDefault("MCP_SSH_DESTINATION_POLICY", "open");
        if (embeddedDestinationGate != null && destinationPolicy != null) {
            throw new IllegalArgumentException("Set SSH destination policy in the node setup.");
        }
        SshDestinationPolicy selected = embeddedDestinationGate == null
                ? SshDestinationPolicy.parse(configuredPolicy) : null;
        try (McpRuntime runtime = new McpRuntime(
                sshTeamService,
                toolGate,
                runtimeMode,
                host,
                port,
                endpoint,
                useManagedAccess ? null : legacyToken,
                requestDebugEnabled,
                oauthIssuer == null ? System.getenv("MCP_OAUTH_ISSUER") : oauthIssuer,
                null,
                oauthDirectory,
                updateChecksEnabled)) {
            runtime.setPersistentStateDirectory(persistentDirectory);
            ManagedSecrets managedSecrets = AuthHsmConfiguration.openManagedSecrets(
                    System.getenv(), persistentDirectory);
            if (managedSecrets != null) runtime.setManagedSecrets(managedSecrets);

            if (embeddedDestinationGate != null) {
                runtime.setSshConnectionGate(embeddedDestinationGate);
            } else if (useManagedAccess || selected != SshDestinationPolicy.OPEN) {
                var store = localAccessStore();
                var servers = new SshServerAccess(store, () -> selected);
                runtime.setSshConnectionGate(servers);
                if (useManagedAccess) {
                    var tokens = new DirectMcpTokens(store, servers);
                    runtime.setDirectBearerTokens(tokens::authenticate, tokens::active);
                }
            }
            runtime.enableLocalAuthentication(java.time.Duration.ofSeconds(Long.parseLong(
                    System.getenv().getOrDefault("MAVERICK_AUTH_TIMEOUT_SECONDS", "300"))),relay.provider());
            runtime.start();
            Runtime.getRuntime().addShutdownHook(new Thread(runtime::close));
            runtime.blockUntilStopped();
            return 0;
        }
    }

    private static boolean isTrue(String value) {
        if (value == null) {
            return false;
        }
        String normalized = value.trim().toLowerCase();
        return "1".equals(normalized) || "true".equals(normalized) || "yes".equals(normalized) || "on".equals(normalized);
    }

    enum ModeOption {
        stdio,
        http
    }
}