package com.jadaptive.mcp;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Input controls are chosen by the caller. Destinations and URL provenance come from the node. */
record ShellInput(InteractionProvider.InputPrompt prompt, String label, Eol eol, int timeoutSeconds) {
    static final String GOOGLE = "gcloud auth login --no-launch-browser";
    static final int DESCRIPTION_LIMIT = 512;
    enum InputPolicy {
        DISABLED,
        USER_APPROVED,
        RESTRICTED
    }
    enum OutputPolicy {
        REDACT,
        SUPPRESS
    }
    enum Eol {
        NONE(""), LF("\n"), CR("\r"), CRLF("\r\n");
        final String suffix;
        Eol(String suffix) { this.suffix = suffix; }
    }

    static boolean google(String command) {
        return GOOGLE.equals(command) || ("~/google-cloud-sdk/bin/" + GOOGLE).equals(command);
    }

    static boolean allowed(String command) {
        return allowed(command, System.getenv("MAVERICK_INPUT_POLICY"),
                System.getenv("MAVERICK_INPUT_COMMANDS"));
    }

    static boolean allowed(String command, String configuredPolicy, String configuredCommands) {
        if (!displayable(command)) return false;
        InputPolicy policy;
        try {
            policy = inputPolicy(configuredPolicy, configuredCommands);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
        return switch (policy) {
            case DISABLED -> false;
            case USER_APPROVED -> true;
            case RESTRICTED -> google(command) || configuredCommands != null
                    && configuredCommands.lines().anyMatch(command::equals);
        };
    }

    static InputPolicy inputPolicy(String configuredPolicy, String configuredCommands) {
        if (configuredPolicy != null) {
            return switch (configuredPolicy.strip().toLowerCase(java.util.Locale.ROOT)) {
                case "disabled" -> InputPolicy.DISABLED;
                case "user-approved" -> InputPolicy.USER_APPROVED;
                case "restricted" -> InputPolicy.RESTRICTED;
                default -> throw new IllegalArgumentException();
            };
        }
        return configuredCommands != null ? InputPolicy.RESTRICTED : InputPolicy.USER_APPROVED;
    }

    static OutputPolicy outputPolicy() {
        return outputPolicy(System.getenv("MAVERICK_INPUT_OUTPUT"));
    }

    static OutputPolicy outputPolicy(String configured) {
        if (configured == null) return OutputPolicy.REDACT;
        return switch (configured.strip().toLowerCase(java.util.Locale.ROOT)) {
            case "redact" -> OutputPolicy.REDACT;
            case "suppress", "strict" -> OutputPolicy.SUPPRESS;
            default -> OutputPolicy.SUPPRESS;
        };
    }

    static boolean displayable(String command) {
        if (command == null || command.isBlank()
                || command.codePointCount(0, command.length()) > CommandBoundary.MAX_COMMAND_CODE_POINTS) return false;
        for (int offset = 0; offset < command.length();) {
            int cp = command.codePointAt(offset);
            int type = Character.getType(cp);
            if (type == Character.CONTROL || type == Character.FORMAT || type == Character.SURROGATE
                    || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR) return false;
            offset += Character.charCount(cp);
        }
        return true;
    }

    static String text(Object value, String fallback, int limit) {
        if (value == null) return fallback;
        if (!(value instanceof String text) || text.isBlank() || text.length() > limit ||
                text.matches("(?s).*[\\p{Cc}\\p{Cf}].*")) throw new IllegalArgumentException();
        return text;
    }

    ShellInput requestedBy(String client) {
        var source = client == null ? "Unspecified" : client.replaceAll("[\\p{Cc}\\p{Cf}]", " ");
        int sourceEnd = Math.min(96, source.length());
        if (sourceEnd > 0 && sourceEnd < source.length() && Character.isHighSurrogate(source.charAt(sourceEnd - 1))) {
            sourceEnd--;
        }
        String prefix = "MCP client (self-reported): "
                + source.substring(0, sourceEnd) + "\n";
        String original = prompt.description();
        int available = Math.max(0, DESCRIPTION_LIMIT - prefix.length());
        int originalEnd = Math.min(available, original.length());
        if (originalEnd > 0 && originalEnd < original.length()
                && Character.isHighSurrogate(original.charAt(originalEnd - 1))) {
            originalEnd--;
        }
        String description = prefix + original.substring(0, originalEnd);
        return new ShellInput(new InteractionProvider.InputPrompt(prompt.title(), description, prompt.command(),
                prompt.eol(), prompt.links()), label, eol, timeoutSeconds);
    }

    static ShellInput parse(Map<String,Object> args, String command, String observed) {
        if (!displayable(command) || observed == null
                || !Set.of("processHandle", "title", "description", "inputLabel", "links",
                "sensitive", "eol", "timeoutSeconds", "confirm").containsAll(args.keySet())
                || !Boolean.TRUE.equals(args.getOrDefault("sensitive", true))) throw new IllegalArgumentException();
        var eol = Eol.valueOf(text(args.get("eol"), "LF", 4));
        Object seconds = args.getOrDefault("timeoutSeconds", 300);
        if (!(seconds instanceof Number n) || n.intValue() < 5 || n.intValue() > 300 ||
                n.doubleValue() != n.intValue()) throw new IllegalArgumentException();
        var links = new ArrayList<InteractionProvider.Link>();
        boolean google = google(command);
        var found = Pattern.compile("(?<!\\S)https://[^\\s]+").matcher(observed);
        var urls = new java.util.LinkedHashSet<String>();
        while (found.find()) urls.add(found.group());
        if (!(args.getOrDefault("links", List.of()) instanceof List<?> supplied) || supplied.size() > 3)
            throw new IllegalArgumentException();
        for (Object item : supplied) {
            if (!(item instanceof Map<?,?> link) || !(link.get("url") instanceof String url)
                    || !urls.contains(url) || !permitted(url, google)) throw new IllegalArgumentException();
            links.add(new InteractionProvider.Link(text(link.get("label"), "Open link", 80), url));
        }
        if (google && links.isEmpty()) {
            String url = urls.stream().filter(u -> permitted(u, true)).findFirst().orElseThrow();
            links.add(new InteractionProvider.Link("Authenticate with Google", url));
        }
        var prompt = new InteractionProvider.InputPrompt(
                text(args.get("title"), google ? "Google Cloud Authentication" : "Secure interactive input", 100),
                text(args.get("description"), google ? "Sign in with Google and enter the authorization code below." :
                        "Submit only if you trust this command and destination.", DESCRIPTION_LIMIT),
                command, eol.name(), links);
        return new ShellInput(prompt, text(args.get("inputLabel"), google ? "Authorization code" : "Input", 100),
                eol, n.intValue());
    }

    static boolean googleLinkReady(String transcript) {
        var links = Pattern.compile("(?<!\\S)https://[^\\s]+(?=\\s)").matcher(transcript);
        while (links.find()) if (permitted(links.group(), true)) return true;
        return false;
    }

    private static boolean permitted(String url, boolean google) {
        try {
            URI uri = URI.create(url);
            if (url.length() > 4096 || !"https".equals(uri.getScheme()) || uri.getHost() == null
                    || !uri.getHost().equals(uri.getRawAuthority()) || uri.getFragment() != null) return false;
            if (google) return uri.getHost().equals("accounts.google.com") &&
                    Set.of("/o/oauth2/auth", "/o/oauth2/v2/auth").contains(uri.getRawPath());
            return System.getenv().getOrDefault("MAVERICK_INPUT_LINK_HOSTS", "").lines().anyMatch(uri.getHost()::equals);
        } catch (IllegalArgumentException badUrl) { return false; }
    }
}
