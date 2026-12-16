package com.jadaptive.mcp;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Local terminal entry point. It never communicates through the MCP transport. */
public final class MaverickAuth {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    private MaverickAuth() {}

    public static void main(String[] args) {
        try {
            run(args);
        } catch (Exception exception) {
            System.err.println("Authentication command could not complete. Check the running instance and terminal.");
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        String action = args.length == 0 ? "interactive" : args[0];
        if (action.equals("help") || action.equals("--help")) {
            System.out.println("maverick-auth [instances | requests | respond REQUEST | cancel REQUEST | credentials list | credentials remove ID]");
            return;
        }
        var all = instances();
        if (action.equals("instances") && args.length == 1) {
            all.forEach(instance -> System.out.println(instance.id() + "  PID " + instance.pid()));
            return;
        }
        if (action.equals("credentials")) {
            if (args.length == 2 && args[1].equals("list")) {
                for (var instance : all) {
                    var listed = call(instance, "/credentials", null);
                    if (listed.statusCode() == 200) {
                        for (var entry : JSON.readTree(listed.body())) {
                            String method = entry.path("method").asText();
                            String destination = method.equals("passphrase")
                                    ? "key " + entry.path("identity").asText().replaceFirst("^(.{12}).*$", "$1")
                                    : "%s@%s:%d".formatted(entry.path("username").asText(),
                                            entry.path("host").asText(), entry.path("port").asInt());
                            System.out.printf("%s  %s  %s  PID %d%n",
                                    entry.path("id").asText(), method, destination, instance.pid());
                        }
                    }
                }
                return;
            }
            if (args.length == 3 && args[1].equals("remove") && args[2].matches("(?:[a-f0-9-]{36}|[a-f0-9]{64})")) {
                for (var instance : all) call(instance, "/credentials/" + args[2], null, true);
                return;
            }
            throw new IOException();
        }
        var pending = new ArrayList<Pending>();
        for (var instance : all) {
            var result = call(instance, "/requests", null);
            if (result.statusCode() != 200) continue;
            for (var entry : JSON.readTree(result.body())) pending.add(new Pending(instance, entry));
        }
        if (action.equals("requests") && args.length == 1) {
            pending.forEach(request -> show(request.instance(), request.details()));
            return;
        }
        Pending selected;
        if (action.equals("interactive") && !pending.isEmpty()) {
            pending.forEach(request -> show(request.instance(), request.details()));
            selected = pending.size() == 1 ? pending.getFirst() : select(pending, console().readLine("Request ID: "));
        } else if ((action.equals("respond") || action.equals("cancel")) && args.length == 2) {
            selected = select(pending, args[1]);
        } else {
            System.out.println("No pending request selected. Run maverick-auth --help for commands.");
            return;
        }

        String path = "/requests/" + selected.details().path("requestId").asText();
        if (action.equals("cancel")) {
            if (call(selected.instance(), path + "/cancel", "{}").statusCode() != 204) throw new IOException();
            System.out.println("Authentication cancelled.");
            return;
        }
        var terminal = console();
        while (true) {
            var result = call(selected.instance(), path, null);
            if (result.statusCode() != 200) throw new IOException();
            JsonNode request = JSON.readTree(result.body());
            String status = request.path("status").asText();
            if (!List.of("authentication_required", "additional_interaction_required", "processing").contains(status)) {
                System.out.println("Authentication " + status + ".");
                if (request.path("saveFailed").asBoolean()) System.err.println("The credential could not be saved.");
                if (!status.equals("authenticated")) throw new IOException();
                return;
            }
            if (status.equals("processing")) {
                Thread.sleep(350);
                continue;
            }
            show(selected.instance(), request);
            var response = JSON.createObjectNode().put("challenge", request.path("challenge").asText());
            var answers = response.putObject("values");
            for (JsonNode field : request.path("fields")) {
                if (!field.path("masked").asBoolean(true)) {
                    String label = field.path("label").asText();
                    String method = request.path("authenticationMethod").asText();
                    var choices = IniCommandGate.APPROVAL.equals(method)
                            && field.path("id").asText().equals("field-0")
                            ? IniCommandGate.ACTIONS : SshAuthenticationBroker.hostKeyChoices(method);
                    boolean skipRule = IniCommandGate.APPROVAL.equals(method)
                            && field.path("id").asText().equals("field-1")
                            && !answers.path("field-0").asText().equals("edit");
                    String value = skipRule ? "" : choices.isEmpty() ? terminal.readLine("%s: ", label)
                            : readChoice(terminal, label, choices, null);
                    if (value == null) {
                        call(selected.instance(), path + "/cancel", "{}");
                        throw new IOException();
                    }
                    answers.put(field.path("id").asText(), value);
                    continue;
                }
                char[] value = terminal.readPassword("%s ", field.path("label").asText());
                if (value == null) {
                    call(selected.instance(), path + "/cancel", "{}");
                    throw new IOException();
                }
                try { answers.put(field.path("id").asText(), new String(value)); }
                finally { Arrays.fill(value, '\0'); }
            }
            if (List.of("password", "passphrase").contains(request.path("authenticationMethod").asText())) {
                boolean canSave = false;
                for (JsonNode option : request.path("retentionOptions")) canSave |= "SAVED".equals(option.asText());
                if (!canSave) terminal.writer().println("Secure saving is unavailable on this MCP server.");
                String label = canSave ? "Retention (1 use once, 2 remember until MCP restart, 3 save securely)"
                        : "Retention (1 use once, 2 remember until MCP restart)";
                String choice = readChoice(terminal, label, canSave ? List.of("1", "2", "3") : List.of("1", "2"), "1");
                if (choice == null) {
                    call(selected.instance(), path + "/cancel", "{}");
                    throw new IOException();
                }
                response.put("retention", canSave && "3".equals(choice) ? "SAVED" :
                        "2".equals(choice) ? "SESSION" : "ONCE");
            }
            if (call(selected.instance(), path + "/respond", JSON.writeValueAsString(response)).statusCode() != 204) {
                throw new IOException();
            }
        }
    }

    private static String readChoice(java.io.Console terminal, String label, List<String> choices, String defaultChoice) {
        String options = String.join("/", choices);
        while (true) {
            String value = terminal.readLine("%s [%s]%s: ", label, options,
                    defaultChoice == null ? "" : " (default " + defaultChoice + ")");
            if (value == null) return null;
            value = value.strip().toLowerCase(java.util.Locale.ROOT);
            if (value.isEmpty() && defaultChoice != null) return defaultChoice;
            if (choices.contains(value)) return value;
            terminal.writer().println("Enter one of " + options + ".");
        }
    }

    private static java.io.Console console() throws IOException {
        var console = System.console();
        if (console == null) {
            System.err.println("A trusted interactive terminal is required. For Docker use docker exec -it.");
            throw new IOException();
        }
        return console;
    }

    private static Pending select(List<Pending> pending, String id) throws IOException {
        return pending.stream().filter(request -> request.details().path("requestId").asText().equals(id))
                .findFirst().orElseThrow(IOException::new);
    }

    private static void show(Instance instance, JsonNode request) {
        System.out.printf("%nRequest %s%nInstance: %s (PID %d)%nHost: %s:%d%nUsername: %s%nMethod: %s%n%s key fingerprint: %s%n",
                request.path("requestId").asText(), instance.id(), instance.pid(),
                request.path("host").asText(), request.path("port").asInt(),
                request.path("username").asText(), request.path("authenticationMethod").asText(),
                request.path("authenticationMethod").asText().startsWith("host-key-") ? "Presented" : "Verified",
                request.path("hostFingerprint").asText());
    }

    static JsonNode decodeInstance(String data) throws IOException {
        return JSON.readTree(data);
    }

    private static List<Instance> instances() throws IOException {
        var result = new ArrayList<Instance>();
        Path root = LocalInteractionProvider.root();
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return result;
        AccessStateFiles.verifyOwnerOnly(root);
        try (var entries = Files.list(root)) {
            for (var entry : entries.toList()) {
                if (!Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) continue;
                try {
                    AccessStateFiles.verifyOwnerOnly(entry);
                    var metadata = decodeInstance(LocalInteractionProvider.readPrivate(entry.resolve("instance.json")));
                    long pid = metadata.path("pid").asLong();
                    var started = Instant.parse(metadata.path("startedAt").asText());
                    var process = ProcessHandle.of(pid);
                    if (process.isEmpty() || !process.get().isAlive()
                            || process.get().info().startInstant().filter(started::equals).isEmpty()) {
                        LocalInteractionProvider.deleteInstance(entry);
                        continue;
                    }
                    result.add(new Instance(metadata.path("id").asText(), pid, metadata.path("port").asInt(),
                            LocalInteractionProvider.readPrivate(entry.resolve("access"))));
                } catch (IOException | RuntimeException ignored) {
                    // Broken or inaccessible instance records cannot authorize a request.
                }
            }
        }
        return result;
    }

    private static HttpResponse<String> call(Instance instance, String path, String json) throws Exception {
        return call(instance, path, json, false);
    }

    private static HttpResponse<String> call(Instance instance, String path, String json, boolean delete) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + instance.port() + path))
                .header("Authorization", "Bearer " + instance.credential()).timeout(Duration.ofSeconds(5));
        return HTTP.send((delete ? request.DELETE() : json == null ? request.GET() : request.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))).build(), HttpResponse.BodyHandlers.ofString());
    }

    private record Instance(String id, long pid, int port, String credential) {}
    private record Pending(Instance instance, JsonNode details) {}
}
