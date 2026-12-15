package com.jadaptive.mcp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Executors;
import tools.jackson.databind.ObjectMapper;

final class LocalInteractionProvider implements AutoCloseable {
    static void runCli(String[] args) {
        MaverickAuth.main(args);
    }

    private final SshAuthenticationBroker broker;
    private final InteractionProvider.Requests requests;

    static InteractionProvider create(SshAuthenticationBroker broker, boolean stdio) {
        return new InteractionProvider() {
            private LocalBrowserInteraction browser;

            public String name() { return "local"; }

            public AutoCloseable start(Requests requests) throws IOException {
                var terminal = new LocalInteractionProvider(broker, requests);
                if (stdio && desktopBrowser(System.getenv(), System.getProperty("os.name"), inContainer())) {
                    try {
                        browser = new LocalBrowserInteraction(requests);
                    } catch (IOException | RuntimeException failure) {
                        System.getLogger(LocalInteractionProvider.class.getName()).log(System.Logger.Level.WARNING,
                                "Local browser authentication unavailable. Use maverick-auth.");
                    }
                }
                return () -> {
                    try {
                        if (browser != null) browser.close();
                    } finally {
                        terminal.close();
                    }
                };
            }

            public String userInstruction(String requestId) {
                return browser == null ? "Run maverick-auth in a trusted terminal for this MCP instance."
                        : "Open the authentication link in a browser on the machine running Maverick SSH MCP.";
            }

            public Optional<String> userUrl(String requestId) {
                return Optional.ofNullable(browser).map(local -> local.url(requestId));
            }

            public Optional<String> userCommand(String requestId) {
                return Optional.of(command(requestId));
            }
        };
    }

    static boolean desktopBrowser(Map<String, String> environment, String platform, boolean container) {
        if (container || environment.containsKey("SSH_CONNECTION") || environment.containsKey("SSH_CLIENT")
                || environment.containsKey("SSH_TTY") || environment.containsKey("CI")) return false;
        String configured = environment.getOrDefault("MAVERICK_AUTH_LOCAL_BROWSER", "auto");
        if (configured.equalsIgnoreCase("false")) return false;
        if (configured.equalsIgnoreCase("true")) return true;
        String os = platform.toLowerCase(Locale.ROOT);
        if (os.startsWith("mac") || os.startsWith("windows")) return true;
        return environment.containsKey("DISPLAY") || environment.containsKey("WAYLAND_DISPLAY");
    }

    private static boolean inContainer() {
        return Files.exists(Path.of("/.dockerenv")) || Files.exists(Path.of("/run/.containerenv"));
    }
    private final ObjectMapper mapper = new ObjectMapper();
    private final String credential = LocalAccessStore.randomToken();
    private final HttpServer server;
    private final Path instance;
    private final java.util.concurrent.ExecutorService executor = Executors.newFixedThreadPool(4);

    LocalInteractionProvider(SshAuthenticationBroker broker) throws IOException {
        this(broker, broker.providerRequests());
    }

    private LocalInteractionProvider(SshAuthenticationBroker broker, InteractionProvider.Requests requests) throws IOException {
        this.broker = broker;
        this.requests = requests;
        AccessStateFiles.createPrivateDirectory(root());
        instance = root().resolve(UUID.randomUUID().toString());
        AccessStateFiles.createPrivateDirectory(instance);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 8);
        server.setExecutor(executor);
        server.createContext("/", this::handle);
        try {
            writePrivate("access", credential);
            writePrivate("instance.json", mapper.writeValueAsString(Map.of(
                    "id", instance.getFileName().toString(), "port", server.getAddress().getPort(),
                    "pid", ProcessHandle.current().pid(), "description", "Maverick SSH MCP",
                    "startedAt", ProcessHandle.current().info().startInstant().orElseThrow().toString())));
            server.start();
        } catch (IOException | RuntimeException failure) {
            close();
            throw failure;
        }
    }

    private void writePrivate(String name, String contents) throws IOException {
        Path temporary = AccessStateFiles.createOwnerOnlyTempFile(instance, ".new-", ".tmp");
        try {
            Files.writeString(temporary, contents);
            Files.move(temporary, instance.resolve(name), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    static Path root() {
        return Path.of(System.getProperty("maverick.auth.directory",
                Path.of(System.getProperty("user.home"), ".maverick-ssh-mcp-runtime", "auth").toString()));
    }

    static String command(String id) {
        if (Files.exists(Path.of("/.dockerenv"))) {
            String container = System.getenv().getOrDefault("HOSTNAME", "");
            if (!container.matches("[a-f0-9]{12,64}")) container = "<container>";
            return "docker exec -it " + container + " maverick-auth respond " + id;
        }
        return "maverick-auth respond " + id;
    }

    static String readPrivate(Path path) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid auth instance");
        AccessStateFiles.verifyOwnerOnly(path);
        if (Files.size(path) > 4096) throw new IOException("Invalid auth instance");
        return Files.readString(path);
    }

    static void deleteInstance(Path directory) throws IOException {
        Files.deleteIfExists(directory.resolve("instance.json"));
        Files.deleteIfExists(directory.resolve("access"));
        Files.deleteIfExists(directory);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            String supplied = exchange.getRequestHeaders().getFirst("Authorization");
            if (supplied == null || !MessageDigest.isEqual(("Bearer " + credential).getBytes(StandardCharsets.US_ASCII),
                    supplied.getBytes(StandardCharsets.US_ASCII))) {
                exchange.sendResponseHeaders(401, -1);
                return;
            }
            try {
                String path = exchange.getRequestURI().getPath();
                boolean get = exchange.getRequestMethod().equals("GET");
                if (get && path.equals("/requests")) {
                    send(exchange, 200, requests.pending().stream().map(LocalInteractionProvider::form).toList());
                    return;
                }
                if (get && path.equals("/credentials")) {
                    send(exchange, 200, broker.credentials());
                    return;
                }
                if (exchange.getRequestMethod().equals("DELETE") && path.matches("/credentials/(?:[a-f0-9-]{36}|[a-f0-9]{64})")) {
                    broker.removeCredential(path.substring("/credentials/".length()));
                    exchange.sendResponseHeaders(204, -1);
                    return;
                }
                String[] parts = path.split("/");
                if (parts.length < 3 || !parts[1].equals("requests")) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                var request = requests.find(parts[2]).orElse(null);
                if (request == null) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                if (get && parts.length == 3) {
                    send(exchange, 200, form(request));
                    return;
                }
                if (parts.length == 4 && exchange.getRequestMethod().equals("POST")) {
                    if (parts[3].equals("cancel")) {
                        requests.cancel(parts[2]);
                        exchange.sendResponseHeaders(204, -1);
                        return;
                    }
                    if (parts[3].equals("respond")) {
                        byte[] body = exchange.getRequestBody().readNBytes(16_385);
                        try {
                            if (body.length > 16_384) {
                                exchange.sendResponseHeaders(413, -1);
                                return;
                            }
                            var json = mapper.readTree(body);
                            var values = new java.util.LinkedHashMap<String, String>();
                            var fields = json.path("values");
                            if (fields.isObject()) {
                                fields.properties().forEach(field -> {
                                    if (!field.getValue().isTextual()) throw new IllegalArgumentException();
                                    values.put(field.getKey(), field.getValue().asText());
                                });
                            }
                            var retention = InteractionProvider.Retention.valueOf(json.path("retention").asText("ONCE"));
                            exchange.sendResponseHeaders(requests.respond(parts[2], json.path("challenge").asText(), values, retention)
                                    ? 204 : 409, -1);
                        } finally {
                            java.util.Arrays.fill(body, (byte) 0);
                        }
                        return;
                    }
                }
                exchange.sendResponseHeaders(404, -1);
            } catch (RuntimeException exception) {
                exchange.sendResponseHeaders(400, -1);
            }
        }
    }

    private static Map<String, Object> form(InteractionProvider.Challenge challenge) {
        var form = new java.util.LinkedHashMap<String, Object>();
        if (challenge.input() != null) form.put("input", challenge.input());
        form.put("requestId", challenge.requestId());
        form.put("challenge", challenge.challengeId());
        form.put("status", challenge.status());
        form.put("authenticationMethod", challenge.method());
        form.put("host", challenge.host());
        form.put("port", challenge.port());
        form.put("username", challenge.username());
        form.put("hostFingerprint", challenge.hostFingerprint());
        form.put("expiresAt", challenge.expiresAt().toString());
        form.put("saveFailed", challenge.saveFailed());
        form.put("retentionOptions", challenge.retentionOptions().stream().map(Enum::name).toList());
        form.put("fields", challenge.fields().stream().map(field ->
                Map.of("id", field.id(), "label", field.label(), "masked", field.masked())).toList());
        return form;
    }

    private void send(HttpExchange exchange, int status, Object value) throws IOException {
        byte[] body = mapper.writeValueAsBytes(value);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
        try { deleteInstance(instance); } catch (IOException ignored) {}
    }
}
