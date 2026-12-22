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
            case "delivered" -> page(tx, Status.OK, "<p>Input delivered. Check the command result in your client.</p>", false);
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
        var html = new StringBuilder("<form method=\"post\" autocomplete=\"off\">")
                .append("<input type=\"hidden\" name=\"challenge\" value=\"")
                .append(escape(request.challengeId())).append("\">")
                .append("<table role=\"presentation\"><tbody><tr><td>Destination</td><td>")
                .append(escape(request.host())).append(" (port ").append(request.port()).append(")")
                .append("</td></tr><tr><td>Username</td><td>").append(escape(request.username()))
                .append("</td></tr><tr><td>Host key fingerprint</td><td>").append(escape(request.hostFingerprint()))
                .append("</td></tr>");
        if (request.input() != null) {
            var input = request.input();
            html.append("<tr><td>Command</td><td><pre style=\"white-space:pre-wrap;overflow-wrap:anywhere;margin:0\">")
                    .append(escape(input.command())).append("</pre>")
                    .append("</td></tr><tr><td>Line ending</td><td>").append(escape(input.eol()))
                    .append("</td></tr><tr><td colspan=\"2\">").append(escape(input.description())).append("</td></tr>");
            for (var link : input.links()) {
                var uri = java.net.URI.create(link.url());
                if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) continue;
                html.append("<tr><td>").append(escape(uri.getHost()))
                        .append("</td><td><a target=\"_blank\" rel=\"noopener noreferrer\" href=\"")
                        .append(escape(link.url())).append("\">").append(escape(link.label())).append(" ↗</a></td></tr>");
            }
        }
        if (IniCommandGate.APPROVAL.equals(request.method())) {
            html.append("<tr><td colspan=\"2\">").append(escape(request.fields().getFirst().label()))
                    .append("</td></tr><tr><td><label for=\"field-1\">")
                    .append(escape(request.fields().get(1).label()))
                    .append("</label></td><td><input id=\"field-1\" name=\"field-1\"></td></tr></tbody></table>")
                    .append("""
                            <button name="field-0" value="once">Allow once</button>
                            <button name="field-0" value="exact">Save exact rule</button>
                            <button name="field-0" value="any">Save broader rule shown above</button>
                            <button name="field-0" value="edit">Save edited rule</button>
                            <button name="field-0" value="reject">Reject</button>
                            """);
        } else if (!choices.isEmpty()) {
            if ("host-key-account".equals(request.method())) {
                html.append("<tr><td colspan=\"2\">").append(escape(request.fields().getFirst().label()))
                        .append("</td></tr>");
            }
            html.append("</tbody></table><p>Compare this fingerprint with one obtained independently before accepting.</p>");
            for (var choice : choices) {
                var label = switch (choice) {
                    case "trust" -> "host-key-account".equals(request.method()) ? "Approve account" : "Trust and save";
                    case "replace" -> "Replace saved key";
                    default -> "Reject";
                };
                html.append("<button name=\"").append(escape(request.fields().getFirst().id()))
                        .append("\" value=\"").append(choice).append("\">").append(label).append("</button> ");
            }
        } else {
            for (var field : request.fields()) {
                var id = escape(field.id());
                html.append("<tr><td><label for=\"").append(id).append("\">").append(escape(field.label()))
                        .append("</label></td><td><input type=\"")
                        .append(field.masked() ? "password" : "text").append("\" id=\"").append(id)
                        .append("\" name=\"").append(id).append("\" autocomplete=\"off\"></td></tr>");
            }
            if (request.retentionOptions().size() > 1) {
                html.append("<tr><td><label for=\"retention\">Keep credential</label></td>")
                        .append("<td><select id=\"retention\" name=\"retention\">");
                for (var option : request.retentionOptions()) {
                    var label = switch (option) {
                        case ONCE -> "Use once";
                        case SESSION -> "Remember until restart";
                        case SAVED -> "Save securely";
                    };
                    html.append("<option value=\"").append(option.name()).append("\">")
                            .append(label).append("</option>");
                }
                html.append("</select></td></tr>");
            }
            html.append("</tbody></table><button>Submit</button> <button name=\"action\" value=\"cancel\">Cancel</button>");
        }
        var heading = request.input() != null ? escape(request.input().title()) : "host-key-account".equals(request.method()) ? "Approve SSH account and host key" : !choices.isEmpty() ? "Host Key Verification"
                : IniCommandGate.APPROVAL.equals(request.method()) ? "SSH Command Approval" : "Authentication required";
        page(tx, Status.OK, html.append("</form>").toString(), false, heading);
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
        page(tx, status, body, refresh, "SSH Authentication");
    }

    private static void page(Transaction tx, Status status, String body, boolean refresh, String heading) {
        headers(tx);
        tx.responseCode(status).response("text/html; charset=utf-8", """
                <!doctype html><html lang="en"><head><meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>""" + heading + """
                </title>
                <style>
                    :root { color-scheme: dark; font: 1rem/1.5 system-ui; background: #000; color: #f3f5f5; }
                    body { margin: 0; }
                    main { max-width: 36rem; margin: 0 auto; padding: 1.5rem; overflow-wrap: anywhere; }
                    h1 { margin: 0 0 1rem; font-size: 1.5rem; line-height: 1.25; }
                    table { width: 100%; table-layout: fixed; border-collapse: collapse; margin-bottom: 1rem; }
                    td { padding: .3rem 0; vertical-align: middle; }
                    td:first-child:not([colspan]) { width: 10rem; padding-right: 1rem; color: #b5c2c2; }
                    input, select, button { box-sizing: border-box; max-width: 100%; font: inherit;
                        padding: .45rem .7rem; border: 1px solid #596867; border-radius: .35rem; }
                    input, select { background: #151c1c; color: inherit; }
                    button { background: #64e5c7; color: #08251f; border-color: transparent;
                        font-weight: 600; cursor: pointer; margin: 0 .25rem .3rem 0; }
                    button[value="reject"], button[value="cancel"] {
                        background: #151c1c; color: #f3f5f5; border-color: #596867; }
                    :focus-visible { outline: 2px solid #64e5c7; outline-offset: 3px; }
                    @media (max-width: 30rem) {
                        td:first-child:not([colspan]) { width: 34%; padding-right: .7rem; }
                    }
                </style>
                """ + (refresh ? "<meta http-equiv=\"refresh\" content=\"2\">" : "")
                + "</head><body><main><h1>" + heading + "</h1>"
                + body + "</main></body></html>");
    }

    @Override
    public void close() {
        server.close();
    }
}
