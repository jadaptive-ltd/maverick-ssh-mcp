package com.jadaptive.mcp;

import java.io.IOException;
import java.time.Duration;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Objects;
import java.util.ServiceLoader;
import java.util.function.Consumer;
import java.util.function.Predicate;

import com.jadaptive.mcp.oauth.FormOAuthAuthorizationProvider;
import com.jadaptive.mcp.oauth.McpOAuthServlet;
import com.jadaptive.mcp.oauth.OAuthAuthorizationProvider;
import com.sshteam.lib.hsm.SshTeamsService;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.servlet.FilterHolder;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.McpJsonMapperSupplier;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;

public final class McpRuntime implements AutoCloseable {

    public enum Mode {
        STDIO,
        HTTP
    }

    public synchronized McpRuntime setManagedSecrets(ManagedSecrets vault) {
        ensureNotStarted();
        managedSecrets = Objects.requireNonNull(vault);
        return this;
    }

    private final HandleRegistry registry = new HandleRegistry();
    private final SshTeamsService sshTeamService;
    private final ToolGate toolGate;
    private SshConnectionGate sshConnectionGate;
    private final Mode mode;
    private final String bindHost;
    private final int bindPort;
    private final String endpoint;
    private final String mcpToken;
    private final String oauthIssuer;
    private final OAuthAuthorizationProvider oauthProvider;
    private final Path oauthStateDirectory;
    private final boolean debugRequests;
    private final McpJsonMapper mcpJsonMapper;
    private final UpdateService updateService;
    private final boolean updateChecksEnabled;

    private Consumer<ServletContextHandler> httpContextCustomizer;
    private Consumer<SshToolAudit> sshAudit;
    static final String AUDIT_SOURCE_IP = McpRuntime.class.getName() + ".sourceIp";
    static final String RELAY_CLIENT = McpRuntime.class.getName() + ".relayClient";
    static final String AUDIT_BRIDGE = McpRuntime.class.getName() + ".bridge";

    public synchronized void setSshAudit(Consumer<SshToolAudit> audit) {
        ensureNotStarted();
        sshAudit = Objects.requireNonNull(audit);
    }
    private Predicate<String> additionalBearerTokenValidator;
    private boolean trustBridgeCaller;
    static final String AUDIT_ACTOR = McpRuntime.class.getName() + ".actor";
    static final String BRIDGE_CALLER = McpRuntime.class.getName() + ".caller";
    private ScopedMcpBearerTokens directTokens;
    private SshAuthenticationBroker authentication;
    private ManagedSecrets managedSecrets;
    private AutoCloseable authManagement;
    private Path persistentStateDirectory;

    /** Sets the root for credential storage. Existing explicit OAuth and device stores keep their paths. */
    public synchronized McpRuntime setPersistentStateDirectory(Path directory) {
        ensureNotStarted();
        if (authentication != null) throw new IllegalStateException("Authentication storage is already configured");
        this.persistentStateDirectory = Objects.requireNonNull(directory);
        return this;
    }

    public synchronized void enableLocalAuthentication(Duration timeout) throws IOException {
        enableLocalAuthentication(timeout, null);
    }

    /** Uses the supplied provider in preference to provider selection from the environment. */
    public synchronized void enableLocalAuthentication(Duration timeout, InteractionProvider provider) throws IOException {
        enableLocalAuthentication(timeout, provider, null);
    }

    /** Route each request to an enabled alternative, retaining the bundled local interaction provider. */
    public synchronized void enableLocalAuthentication(Duration timeout, InteractionProvider provider,
            java.util.function.BooleanSupplier alternativeAvailable) throws IOException {
        ensureNotStarted();
        if (authentication != null) throw new IllegalStateException("Local authentication is already enabled");
        if (timeout.isZero() || timeout.isNegative()) throw new IllegalArgumentException("Invalid authentication timeout");
        var vault = AuthHsmConfiguration.open(System.getenv(),
                McpStorage.persistentDirectory(persistentStateDirectory, oauthStateDirectory));
        var broker = new SshAuthenticationBroker(timeout, vault);
        try {
            if (provider == null) {
                String name = System.getenv().getOrDefault("MAVERICK_AUTH_INTERACTION_PROVIDER", "local");
                provider = name.equals("local") ? LocalInteractionProvider.create(broker, mode == Mode.STDIO) :
                        java.util.ServiceLoader.load(InteractionProvider.class).stream()
                                .map(java.util.ServiceLoader.Provider::get).filter(candidate -> name.equals(candidate.name()))
                                .findFirst().orElseThrow(() -> new IOException("Unknown authentication interaction provider"));
            }
            if (alternativeAvailable != null) {
                provider = new FallbackInteractionProvider(LocalInteractionProvider.create(broker, mode == Mode.STDIO), provider, alternativeAvailable);
            }
            broker.setInteractionProvider(provider);
            authManagement = provider.start(broker.providerRequests());
            authentication = broker;
            registry.reviewBroker = broker;
            if (toolGate instanceof IniCommandGate commandGate) commandGate.setBroker(broker);
        } catch (IOException | RuntimeException | java.util.ServiceConfigurationError exception) {
            broker.close();
            throw exception;
        }
    }
    private boolean restrictedToolset;

    /** Expose SSH and Teams onboarding on the bridge. Direct bearer sessions remain scoped. */
    public synchronized void useBridgeTools() {
        ensureNotStarted();
        restrictedToolset = true;
    }

    private boolean started;
    private McpSyncServer mcpServer;
    private Server httpServer;
    private McpOAuthServlet oauthServlet;

    McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint, System.getenv("MCP_TOKEN"), false,
                System.getenv("MCP_OAUTH_ISSUER"), null);
    }

    public McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            boolean debugRequests) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint, System.getenv("MCP_TOKEN"), debugRequests,
                System.getenv("MCP_OAUTH_ISSUER"), null);
    }

    McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            String mcpToken) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint, mcpToken, false, null, null);
    }

    McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            String mcpToken, boolean debugRequests) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint, mcpToken, debugRequests, null, null);
    }

    /**
     * Creates a runtime with a custom HTTP OAuth authorization flow. Passing a
     * provider enables OAuth even when no static MCP token is configured.
     */
    public McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            String mcpToken, boolean debugRequests, String oauthIssuer, OAuthAuthorizationProvider oauthProvider) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint,
                mcpToken, debugRequests, oauthIssuer, oauthProvider, defaultOAuthStateDirectory());
    }

    public McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            String mcpToken, boolean debugRequests, String oauthIssuer, OAuthAuthorizationProvider oauthProvider,
            Path oauthStateDirectory) {
        this(sshTeamService, toolGate, mode, bindHost, bindPort, endpoint, mcpToken, debugRequests,
                oauthIssuer, oauthProvider, oauthStateDirectory, updateChecksEnabled(System.getenv("MCP_UPDATE_CHECK")));
    }

    public McpRuntime(SshTeamsService sshTeamService, ToolGate toolGate, Mode mode, String bindHost, int bindPort, String endpoint,
            String mcpToken, boolean debugRequests, String oauthIssuer, OAuthAuthorizationProvider oauthProvider,
            Path oauthStateDirectory, boolean updateChecksEnabled) {
        this.sshTeamService = sshTeamService;
        this.toolGate = toolGate == null ? new DumbToolGate() : toolGate;
        this.mode = mode;
        this.bindHost = bindHost;
        this.bindPort = bindPort;
        this.endpoint = endpoint;
        this.mcpToken = emptyToNull(mcpToken);
        this.oauthIssuer = oauthIssuer;
        this.oauthProvider = oauthProvider != null
                 ? oauthProvider
                 : this.mcpToken == null ? null : new FormOAuthAuthorizationProvider(this.mcpToken);
        this.oauthStateDirectory = oauthStateDirectory == null ? defaultOAuthStateDirectory() : oauthStateDirectory;
        this.debugRequests = debugRequests;
        this.mcpJsonMapper = createJsonMapper();
        this.updateService = new UpdateService(currentVersion(), this.oauthStateDirectory);
        this.updateChecksEnabled = updateChecksEnabled;
    }

    /**
     * Registers trusted code that can attach servlets, filters, or a session
     * handler to the runtime-owned root HTTP context before it starts.
     */
    public synchronized McpRuntime setHttpContextCustomizer(
            Consumer<ServletContextHandler> httpContextCustomizer) {
        ensureNotStarted();
        this.httpContextCustomizer = Objects.requireNonNull(
                httpContextCustomizer, "httpContextCustomizer");
        return this;
    }

    /**
     * Registers an additional MCP bearer-token validator. The predicate receives
     * only the bearer token and should read embedding-owned state if rotation is
     * required.
     */
    public synchronized McpRuntime setAdditionalBearerTokenValidator(
            Predicate<String> additionalBearerTokenValidator) {
        ensureNotStarted();
        trustBridgeCaller = false;
        this.additionalBearerTokenValidator = Objects.requireNonNull(
                additionalBearerTokenValidator, "additionalBearerTokenValidator");
        return this;
    }

    /** Only for a trusted forwarding proxy that strips external caller headers. */
    public synchronized McpRuntime setBridgeBearerTokenValidator(Predicate<String> validator) {
        setAdditionalBearerTokenValidator(validator);
        trustBridgeCaller = true;
        return this;
    }

    /** Replaces the static direct credential with independently scoped MCP credentials. */
    public synchronized void setDirectBearerTokens(
            java.util.function.Function<String, DirectBearerAccess> resolver) {
        setDirectBearerTokens(resolver, id -> true);
    }

    public synchronized void setDirectBearerTokens(java.util.function.Function<String, DirectBearerAccess> resolver,
            java.util.function.Predicate<String> active) {
        ensureNotStarted();
        if (mode != Mode.HTTP) {
            throw new IllegalStateException("Direct bearer credentials require HTTP mode");
        }
        directTokens = new ScopedMcpBearerTokens(resolver, active, this::createHttpTransport,
                (spec, handles, gate) -> buildServer(spec, handles, gate, true));
    }

    public void revokeDirectBearerToken(String id) {
        if (directTokens != null) {
            directTokens.revoke(id);
        }
    }

    public record DirectBearerAccess(String id, java.time.Instant expiresAt, SshConnectionGate gate) {
        public DirectBearerAccess {
            Objects.requireNonNull(id);
            Objects.requireNonNull(expiresAt);
            Objects.requireNonNull(gate);
        }
    }

    private HttpServletStreamableServerTransportProvider createHttpTransport() {
        return HttpServletStreamableServerTransportProvider.builder()
                .jsonMapper(mcpJsonMapper).mcpEndpoint(normalizedEndpoint())
                .contextExtractor(request -> io.modelcontextprotocol.common.McpTransportContext.create(java.util.Map.of(
                        RELAY_CLIENT, Objects.toString(request.getAttribute(RELAY_CLIENT), ""),
                        AUDIT_ACTOR, Objects.requireNonNullElse(request.getAttribute(AUDIT_ACTOR), ""),
                        BRIDGE_CALLER, Objects.toString(request.getAttribute(BRIDGE_CALLER), ""),
                        AUDIT_SOURCE_IP, request.getRemoteAddr(),
                        AUDIT_BRIDGE, Boolean.TRUE.equals(request.getAttribute(AUDIT_BRIDGE)))))
                .keepAliveInterval(Duration.ofSeconds(15)).build();
    }

    public synchronized void start() throws Exception {
        ensureNotStarted();
        started = true;
        updateService.start(updateChecksEnabled);
        if (mode == Mode.STDIO) {
            StdioServerTransportProvider transport = new StdioServerTransportProvider(mcpJsonMapper);
            mcpServer = buildServer(McpServer.sync(transport));
            return;
        }

        var transport = createHttpTransport();

        mcpServer = buildServer(McpServer.sync(transport));
        httpServer = new Server();
        ServerConnector connector = new ServerConnector(httpServer);
        connector.setHost(bindHost);
        connector.setPort(bindPort);
        httpServer.addConnector(connector);

        ServletContextHandler context = new ServletContextHandler(ServletContextHandler.NO_SESSIONS);
        context.setContextPath("/");
        if (directTokens == null && oauthProvider != null) {
            oauthServlet = new McpOAuthServlet(normalizedEndpoint(), oauthIssuer, oauthProvider,
                    mcpJsonMapper, oauthStateDirectory);
            ServletHolder oauthHolder = new ServletHolder(oauthServlet);
            context.addServlet(oauthHolder, "/oauth/*");
            context.addServlet(oauthHolder, "/.well-known/*");
        }
        if (directTokens != null || mcpToken != null || oauthServlet != null || additionalBearerTokenValidator != null) {
            context.addFilter(
                    new FilterHolder(new BearerTokenFilter(
                            directTokens == null ? mcpToken : null, oauthServlet, additionalBearerTokenValidator, directTokens)),
                    normalizedEndpoint() + "/*",
                    EnumSet.of(DispatcherType.REQUEST));
        }
        context.addServlet(new ServletHolder(transport), normalizedEndpoint() + "/*");
        if (httpContextCustomizer != null) {
            httpContextCustomizer.accept(context);
        }
        httpServer.setHandler(context);
        httpServer.start();
        if (directTokens != null) directTokens.start();
    }

    public void blockUntilStopped() throws Exception {
        if (mode == Mode.HTTP && httpServer != null) {
            httpServer.join();
            return;
        }
        Thread.currentThread().join();
    }

    int httpPort() {
        if (httpServer == null || httpServer.getConnectors().length == 0) {
            return -1;
        }
        return ((ServerConnector) httpServer.getConnectors()[0]).getLocalPort();
    }

    @Override
    public void close() {
        if (authManagement != null) {
            try {
                authManagement.close();
            } catch (Exception ignored) {
            }
        }
        if (authentication != null) authentication.close();
        if (directTokens != null) directTokens.close();
        try {
            registry.close();
        }
        catch (Exception ignored) {
        }

        updateService.close();

        if (mcpServer != null) {
            try {
                mcpServer.closeGracefully();
            }
            catch (Exception ignored) {
            }
        }

        if (httpServer != null) {
            try {
                httpServer.stop();
            }
            catch (Exception ignored) {
            }
        }

        if (directTokens == null && oauthProvider != null) {
            try {
                oauthProvider.close();
            }
            catch (Exception ignored) {
            }
        }
    }

    public synchronized void setSshConnectionGate(SshConnectionGate gate) {
        ensureNotStarted();
        sshConnectionGate = java.util.Objects.requireNonNull(gate);
    }

    private void ensureNotStarted() {
        if (started) {
            throw new IllegalStateException("McpRuntime embedding configuration cannot be changed after start");
        }
    }

    private McpSyncServer buildServer(McpServer.SyncSpecification<?> specification) {
        return buildServer(specification, registry, sshConnectionGate, false);
    }

    private McpSyncServer buildServer(McpServer.SyncSpecification<?> specification, HandleRegistry handles,
            SshConnectionGate gate, boolean scoped) {
        McpToolset.register(specification, handles, toolGate, sshTeamService, updateService,
                debugRequests, mode == Mode.STDIO, gate, scoped || restrictedToolset, authentication, managedSecrets,
                sshAudit, restrictedToolset && !scoped);
        return specification
                .serverInfo("maverick-mcp", updateService.currentVersion())
                .instructions("Maverick Synergy MCP server. Default to shell_open and shell_exec. Reuse the shellHandle to retain working directory, environment and shell settings."
                        + " Read prompts and results using shell_process_read. If the command polls for external approval, share the public HTTPS link and provider user code in chat and poll shell_process_read. Do not request input or a dummy acknowledgement."
                        + " For non-secret structured questions use secure_relay_form. Form answers return to the AI. Never use this for credentials or authorisation."
                        + " For managed credentials use ssh_secret_list and ssh_secret_create, then pass secrets as environment-name to stored-name mappings on shell_exec."
                        + " Use shell_process_inject_secret for stored input on a waiting process. For fresh input use shell_process_request_input on its handle. Put instructions and any sign-in URL in displayFields and show only the Secure Relay interaction link. Never expose tokens, private links or secrets. Never ask for secrets in chat or send the user to a terminal when Relay can handle the prompt."
                        + " Use shell_execute_and_output only for a blocking non-interactive command. Use ssh_exec only when isolation from the persistent shell is specifically required."
                        + " Open additional shells for independent environments or concurrent work. Use shell_close when finished."
                        + " Use sftp_open with an sshHandle before calling tools that require an sftpHandle."
                        + " If a tool returns operationId and pollAfterSeconds, show any new interactionUrl immediately."
                        + " Poll only the returned pollTool with operationId at that interval until completed, rejected,"
                        + " failed, cancelled or expired. Approval continues work automatically. Never repeat the original"
                        + " action to check progress. Use shell_process_request_input for secure input and never ask for secrets in chat.")
                .requestTimeout(Duration.ofSeconds(60))
                .immediateExecution(true)
                .build();
    }

    private String normalizedEndpoint() {
        if (endpoint == null || endpoint.isBlank()) {
            return "/mcp";
        }
        return endpoint.startsWith("/") ? endpoint : "/" + endpoint;
    }

    private static String emptyToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    static McpJsonMapper createJsonMapper() {
        return ServiceLoader.load(McpJsonMapperSupplier.class)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("No McpJsonMapperSupplier found on classpath."))
                .get();
    }

    private static String currentVersion() {
        return BuildVersion.current();
    }

    private static Path defaultOAuthStateDirectory() {
        return McpStorage.oauthDirectory(null);
    }

    static boolean updateChecksEnabled(String configured) {
        if (configured == null || configured.isBlank()) {
            return true;
        }
        return switch (configured.trim().toLowerCase(java.util.Locale.ROOT)) {
            case "0", "false", "no", "off", "disabled" -> false;
            default -> true;
        };
    }

    private final class BearerTokenFilter implements Filter {

        private static final System.Logger LOGGER =
                System.getLogger(BearerTokenFilter.class.getName());
        private final String expectedToken;
        private final McpOAuthServlet oauthServlet;
        private final Predicate<String> additionalValidator;
        private final ScopedMcpBearerTokens directTokens;

        private BearerTokenFilter(
                String token,
                McpOAuthServlet oauthServlet,
                Predicate<String> additionalValidator, ScopedMcpBearerTokens directTokens) {
            this.expectedToken = token;
            this.oauthServlet = oauthServlet;
            this.additionalValidator = additionalValidator;
            this.directTokens = directTokens;
        }

        @Override
        public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            if (!(request instanceof HttpServletRequest httpRequest)
                    || !(response instanceof HttpServletResponse httpResponse)) {
                chain.doFilter(request, response);
                return;
            }

            if ("OPTIONS".equalsIgnoreCase(httpRequest.getMethod())) {
                httpResponse.setHeader("Access-Control-Allow-Origin", "*");
                httpResponse.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
                httpResponse.setHeader("Access-Control-Allow-Headers",
                        "Authorization, Content-Type, MCP-Protocol-Version, MCP-Session-Id, Last-Event-ID");
                httpResponse.setStatus(HttpServletResponse.SC_NO_CONTENT);
                return;
            }

            String authorization = httpRequest.getHeader("Authorization");
            String bearerToken = authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                    ? authorization.substring(7)
                    : null;
            if (directTokens != null && bearerToken != null && directTokens.serve(bearerToken, request, response)) {
                return;
            }
            boolean staticTokenAccepted = expectedToken != null && expectedToken.equals(bearerToken);
            boolean oauthTokenAccepted = oauthServlet != null && oauthServlet.acceptsAccessToken(bearerToken);
            boolean additionalTokenAccepted = false;
            if (!staticTokenAccepted && !oauthTokenAccepted
                    && additionalValidator != null && bearerToken != null && !bearerToken.isEmpty()) {
                try {
                    additionalTokenAccepted = additionalValidator.test(bearerToken);
                }
                catch (RuntimeException ignored) {
                    LOGGER.log(System.Logger.Level.WARNING,
                            "Additional bearer-token validator failed; request rejected");
                    additionalTokenAccepted = false;
                }
            }
            if (!staticTokenAccepted && !oauthTokenAccepted && !additionalTokenAccepted) {
                httpResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                String challenge = "Bearer";
                if (oauthServlet != null) {
                    challenge += " resource_metadata=\"" + oauthServlet.protectedResourceMetadataUrl(httpRequest) + "\"";
                }
                httpResponse.setHeader("WWW-Authenticate", challenge);
                httpResponse.setHeader("Access-Control-Allow-Origin", "*");
                httpResponse.setHeader("Access-Control-Expose-Headers", "WWW-Authenticate, MCP-Session-Id");
                httpResponse.setContentType("text/plain;charset=UTF-8");
                httpResponse.getWriter().write("Unauthorized");
                return;
            }

            // Shared credentials identify the access mechanism, never an individual member.
            if (staticTokenAccepted || oauthTokenAccepted) {
                request.setAttribute(AUDIT_ACTOR, new SshToolAudit.Actor("",
                        staticTokenAccepted ? "Direct token" : "Local OAuth", ""));
            }
            if (additionalTokenAccepted) {
                request.setAttribute(AUDIT_BRIDGE, true);
                var callers = httpRequest.getHeaders("X-Jadaptive-Caller");
                if (trustBridgeCaller && callers.hasMoreElements()) {
                    String caller = callers.nextElement();
                    if (callers.hasMoreElements() || !caller.matches("prf_[0-9a-f]{64}")) {
                        httpResponse.sendError(HttpServletResponse.SC_BAD_REQUEST);
                        return;
                    }
                    request.setAttribute(BRIDGE_CALLER, caller);
                    var actors = httpRequest.getHeaders("X-Jadaptive-Audit");
                    try {
                        var names = httpRequest.getHeaders("X-Jadaptive-Client");
                        if (names.hasMoreElements()) {
                            String encoded = names.nextElement();
                            if (encoded.length() > 432 || names.hasMoreElements()) throw new IllegalArgumentException();
                            request.setAttribute(RELAY_CLIENT, new String(java.util.Base64.getUrlDecoder().decode(encoded),
                                    java.nio.charset.StandardCharsets.UTF_8));
                        }
                        var actor = actors.hasMoreElements() ? SshToolAudit.Actor.decode(actors.nextElement())
                                : new SshToolAudit.Actor(caller, "", "");
                        if (actors.hasMoreElements()) throw new IllegalArgumentException();
                        request.setAttribute(AUDIT_ACTOR, actor);
                    } catch (IllegalArgumentException malformed) {
                        httpResponse.sendError(HttpServletResponse.SC_BAD_REQUEST);
                        return;
                    }
                }
            }
            chain.doFilter(request, response);
        }
    }
}