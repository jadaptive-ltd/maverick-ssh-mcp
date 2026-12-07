package com.jadaptive.mcp;

import com.sshtools.uhttpd.UHTTPD;
import com.sshtools.uhttpd.UHTTPD.Status;
import com.sshtools.uhttpd.UHTTPD.Transaction;
import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class LocalBrowserInteraction implements AutoCloseable {
    private static final String ROUTE = "/auth/[a-f0-9-]{36}/[A-Za-z0-9_-]{43}";
    private static final int MAX_FORM_BYTES = 16384;

    private final InteractionProvider.Requests requests;
    private final String signingKey = LocalAccessStore.randomToken();
    private final UHTTPD.RootContext server;
    private final String authority;

    LocalBrowserInteraction(InteractionProvider.Requests requests) throws IOException {
        this.requests = requests;
        server = UHTTPD.server().withHttpAddress("127.0.0.1").withHttp(0)
                .withRunner(UHTTPD.threadPoolRunner().withThreads(4).build())
                .withoutCache().withoutCompression().withKeepaliveTimeoutSecs(3).asDaemon()
                .status(Status.INTERNAL_SERVER_ERROR, tx -> page(tx, Status.INTERNAL_SERVER_ERROR,
                        "<p>Unable to display the authentication request.</p>", false))
                .get(ROUTE, this::show).post(ROUTE, this::submit).build();
        authority = "127.0.0.1:" + server.httpPort().orElseThrow();
        server.start();
    }

    String url(String id) {
        return "http://" + authority + "/auth/" + id + "/" + token(id);
    }

    private String token(String id) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(signingKey.getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(mac.doFinal(id.getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Cannot authorise a browser request", failure);
        }
    }

    private InteractionProvider.Challenge find(Transaction tx) {
        if (!authority.equals(tx.headerOr("Host").orElse("")) || tx.queryString().isPresent()) return null;
        String[] parts = tx.path().split("/");
        if (!MessageDigest.isEqual(token(parts[2]).getBytes(StandardCharsets.US_ASCII),
                parts[3].getBytes(StandardCharsets.US_ASCII))) return null;
        return requests.find(parts[2]).filter(request -> Instant.now().isBefore(request.expiresAt())).orElse(null);
    }

    private void show(Transaction tx) {
        var request = find(tx);
        if (request == null) {
            page(tx, Status.NOT_FOUND, "<p>This authentication link is invalid or has expired.</p>", false);
            return;
        }
        switch (request.status()) {
            case "authentication_required", "additional_interaction_required" -> form(tx, request);
            case "processing" -> page(tx, Status.OK, "<p>Checking your response…</p>", true);
            case "authenticated" -> page(tx, Status.OK,
                    (request.saveFailed() ? "<p>Authentication completed, but the credential could not be saved.</p>"
                            : "<p>Authentication completed.</p>")
                            + "<p>Return to your MCP client to continue.</p>", false);
            case "cancelled" -> page(tx, Status.OK, "<p>Authentication cancelled.</p>", false);
            default -> page(tx, Status.OK, "<p>Authentication ended. Return to your MCP client for status.</p>", false);
        }
    }

    private void submit(Transaction tx) throws IOException {
        var request = find(tx);
        if (request == null || !("http://" + authority).equals(tx.headerOr("Origin").orElse(""))) {
            page(tx, Status.FORBIDDEN, "<p>This authentication response was refused.</p>", false);
            return;
        }
        if (!tx.headerOr("Content-Type").orElse("").equals("application/x-www-form-urlencoded")) {
            page(tx, Status.BAD_REQUEST, "<p>Invalid form submission.</p>", false);
            return;
        }
        byte[] body = tx.request().asStream().readNBytes(MAX_FORM_BYTES + 1);
        try {
            if (body.length > MAX_FORM_BYTES) {
                page(tx, Status.REQUEST_ENTITY_TOO_LARGE, "<p>The response is too large.</p>", false);
                return;
            }
            var fields = decode(body);
            var challenge = fields.remove("challenge");
            if (challenge == null || !challenge.equals(request.challengeId())) {
                page(tx, Status.CONFLICT, "<p>This prompt has changed. Open the original link again.</p>", false);
                return;
            }
            boolean cancel = "cancel".equals(fields.remove("action"));
            var retention = fields.remove("retention");
            boolean accepted = cancel ? requests.cancel(request.requestId())
                    : requests.respond(request.requestId(), challenge, fields, retention == null
                            ? InteractionProvider.Retention.ONCE : InteractionProvider.Retention.valueOf(retention));
            if (accepted) {
                headers(tx);
                tx.responseCode(Status.SEE_OTHER).header("Location", tx.path());
            } else {
                page(tx, Status.CONFLICT, "<p>This prompt has changed. Open the original link again.</p>", false);
            }
        } catch (IllegalArgumentException invalid) {
            page(tx, Status.BAD_REQUEST, "<p>Invalid form submission.</p>", false);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    private static Map<String, String> decode(byte[] body) {
        var values = new LinkedHashMap<String, String>();
        for (String field : new String(body, StandardCharsets.UTF_8).split("&", -1)) {
            String[] pair = field.split("=", 2);
            if (pair.length != 2 || values.putIfAbsent(URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                    URLDecoder.decode(pair[1], StandardCharsets.UTF_8)) != null) {
                throw new IllegalArgumentException("Invalid form");
            }
        }
        return values;
    }

    private static void form(Transaction tx, InteractionProvider.Challenge request) {
        var choices = SshAuthenticationBroker.hostKeyChoices(request.method());
        var html = new StringBuilder("<dl><dt>Destination</dt><dd>")
                .append(escape(request.host())).append(" (port ").append(request.port()).append(")")
                .append("</dd><dt>Username</dt><dd>").append(escape(request.username()))
                .append("</dd><dt>Method</dt><dd>").append(escape(request.method()))
                .append("</dd><dt>Host key fingerprint</dt><dd>").append(escape(request.hostFingerprint()))
                .append("</dd></dl><form method=\"post\" autocomplete=\"off\">")
                .append("<input type=\"hidden\" name=\"challenge\" value=\"")
                .append(escape(request.challengeId())).append("\">");
        if (IniCommandGate.APPROVAL.equals(request.method())) {
            html.append("<p>").append(escape(request.fields().getFirst().label())).append("</p>")
                    .append("<p><label>").append(escape(request.fields().get(1).label()))
                    .append("<br><input name=\"field-1\"></label></p>")
                    .append("""
                            <button name="field-0" value="once">Allow once</button>
                            <button name="field-0" value="exact">Save exact rule</button>
                            <button name="field-0" value="any">Save broader rule shown above</button>
                            <button name="field-0" value="edit">Save edited rule</button>
                            <button name="field-0" value="reject">Reject</button>
                            """);
        } else if (!choices.isEmpty()) {
            html.append("<p>Compare this fingerprint with one obtained independently before accepting.</p>");
            for (var choice : choices) {
                var label = switch (choice) {
                    case "trust" -> "Trust and save";
                    case "replace" -> "Replace saved key";
                    default -> "Reject";
                };
                html.append("<button name=\"").append(escape(request.fields().getFirst().id()))
                        .append("\" value=\"").append(choice).append("\">").append(label).append("</button> ");
            }
        } else {
            for (var field : request.fields()) {
                html.append("<p><label>").append(escape(field.label())).append("<br><input type=\"")
                        .append(field.masked() ? "password" : "text").append("\" name=\"")
                        .append(escape(field.id())).append("\" autocomplete=\"off\"></label></p>");
            }
            if (request.retentionOptions().size() > 1) {
                html.append("<p><label>Keep credential <select name=\"retention\">");
                for (var option : request.retentionOptions()) {
                    var label = switch (option) {
                        case ONCE -> "Use once";
                        case SESSION -> "Remember until restart";
                        case SAVED -> "Save securely";
                    };
                    html.append("<option value=\"").append(option.name()).append("\">")
                            .append(label).append("</option>");
                }
                html.append("</select></label></p>");
            }
            html.append("<button>Submit</button> <button name=\"action\" value=\"cancel\">Cancel</button>");
        }
        page(tx, Status.OK, html.append("</form>").toString(), false);
    }

    private static String escape(String text) {
        return text == null ? "" : text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static void headers(Transaction tx) {
        tx.header("Cache-Control", "no-store")
                .header("Referrer-Policy", "same-origin")
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY")
                .header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                        + "form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    }

    private static void page(Transaction tx, Status status, String body, boolean refresh) {
        headers(tx);
        tx.responseCode(status).response("text/html; charset=utf-8", """
                <!doctype html><html lang="en"><head><meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Maverick SSH authentication</title>
                <style>
                    :root { color-scheme: light dark; font: 1rem system-ui; }
                    main { max-width: 40rem; margin: 4rem auto; padding: 0 1rem; overflow-wrap: anywhere; }
                    dt { font-weight: 600; } dd { margin: 0 0 .75rem; }
                    input, select, button { font: inherit; padding: .4rem; }
                </style>
                """ + (refresh ? "<meta http-equiv=\"refresh\" content=\"2\">" : "")
                + "</head><body><main><h1>Maverick SSH authentication</h1>"
                + body + "</main></body></html>");
    }

    @Override
    public void close() {
        server.close();
    }
}
