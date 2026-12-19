package com.jadaptive.mcp;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Input controls are chosen by the caller; destinations and command visibility come from the process. */
record ShellInput(InteractionProvider.InputPrompt prompt, String label, Eol eol, int timeoutSeconds) {
    static final int DESCRIPTION_LIMIT = 512;
    static final int DISPLAY_FIELD_LIMIT = 8;
    static final int LINK_LIMIT = 3;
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
            case RESTRICTED -> configuredCommands != null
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
        if (!(value instanceof String text) || text.isBlank() || text.length() > limit
                || !printable(text)) throw new IllegalArgumentException();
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

    static ShellInput parse(Map<String,Object> args, String command) {
        return parse(args, command, System.getenv("MAVERICK_INPUT_LINK_HOSTS"));
    }

    static ShellInput parse(Map<String,Object> args, String command, String allowedHosts) {
        if (!displayable(command)
                || !Set.of("processHandle", "title", "description", "inputLabel", "links", "displayFields",
                "sensitive", "eol", "timeoutSeconds", "confirm").containsAll(args.keySet())
                || !Boolean.TRUE.equals(args.getOrDefault("sensitive", true))) throw new IllegalArgumentException();
        var eol = Eol.valueOf(text(args.get("eol"), "LF", 4));
        Object seconds = args.getOrDefault("timeoutSeconds", 300);
        if (!(seconds instanceof Number n) || n.intValue() < 5 || n.intValue() > 300 ||
                n.doubleValue() != n.intValue()) throw new IllegalArgumentException();
        List<InteractionProvider.Link> links;
        String description;
        if (args.containsKey("displayFields")) {
            if (args.containsKey("description") || args.containsKey("links")) throw new IllegalArgumentException();
            var display = displayFields(args.get("displayFields"), allowedHosts);
            description = display.description();
            links = display.links();
        } else {
            description = text(args.get("description"),
                    "Submit only if you trust this command and destination.", DESCRIPTION_LIMIT);
            links = links(args.getOrDefault("links", List.of()), allowedHosts);
        }
        var prompt = new InteractionProvider.InputPrompt(
                text(args.get("title"), "Secure interactive input", 100),
                description, command, eol.name(), links);
        return new ShellInput(prompt, text(args.get("inputLabel"), "Input", 100), eol, n.intValue());
    }

    private record Display(String description, List<InteractionProvider.Link> links) {}

    private static Display displayFields(Object value, String allowedHosts) {
        if (!(value instanceof List<?> fields) || fields.isEmpty() || fields.size() > DISPLAY_FIELD_LIMIT)
            throw new IllegalArgumentException();
        var text = new ArrayList<String>();
        var links = new ArrayList<InteractionProvider.Link>();
        for (Object item : fields) {
            if (!(item instanceof Map<?, ?> field) || !(field.get("type") instanceof String type)) {
                throw new IllegalArgumentException();
            }
            switch (type) {
                case "text" -> {
                    if (!field.keySet().equals(Set.of("type", "value"))
                            || !(field.get("value") instanceof String supplied)) throw new IllegalArgumentException();
                    text.add(text(supplied, null, DESCRIPTION_LIMIT));
                }
                case "link" -> {
                    if (!field.keySet().equals(Set.of("type", "label", "url"))
                            || !(field.get("label") instanceof String)) throw new IllegalArgumentException();
                    links.add(link(field, allowedHosts));
                }
                default -> throw new IllegalArgumentException();
            }
        }
        if (links.size() > LINK_LIMIT) throw new IllegalArgumentException();
        String description = text.isEmpty()
                ? "Submit only if you trust this command and destination."
                : String.join("\n", text);
        if (description.length() > DESCRIPTION_LIMIT)
            throw new IllegalArgumentException();
        return new Display(description, links);
    }

    private static List<InteractionProvider.Link> links(Object value, String allowedHosts) {
        if (!(value instanceof List<?> supplied) || supplied.size() > LINK_LIMIT) throw new IllegalArgumentException();
        var links = new ArrayList<InteractionProvider.Link>(supplied.size());
        for (Object item : supplied) {
            if (!(item instanceof Map<?, ?> field)) throw new IllegalArgumentException();
            links.add(link(field, allowedHosts));
        }
        return links;
    }

    private static InteractionProvider.Link link(Map<?, ?> field, String allowedHosts) {
        if (!(field.get("url") instanceof String url) || !permitted(url, allowedHosts))
            throw new IllegalArgumentException();
        return new InteractionProvider.Link(text(field.get("label"), "Open link", 80), url);
    }

    private static boolean permitted(String url, String allowedHosts) {
        try {
            URI uri = URI.create(url);
            if (url.length() > 4096 || !printable(url) || hasWhitespace(url)
                    || !url.startsWith("https://") || uri.getRawFragment() != null || uri.getRawUserInfo() != null
                    || uri.getHost() == null || !uri.getHost().equals(uri.getRawAuthority())
                    || uri.getRawQuery() != null && uri.getRawPath().isEmpty()
                    || !dnsHost(uri.getHost()))
                return false;
            return allowedHosts == null || allowedHosts.lines()
                    .anyMatch(host -> dnsHost(host) && uri.getHost().equalsIgnoreCase(host));
        } catch (IllegalArgumentException badUrl) { return false; }
    }

    private static boolean dnsHost(String host) {
        if (host.isEmpty() || host.length() > 253 || !host.chars().allMatch(c ->
                c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z'
                        || c >= 'a' && c <= 'z')) return false;
        boolean hasLetter = false;
        boolean numericAddress = true;
        int start = 0;
        for (int index = 0; index <= host.length(); index++) {
            if (index != host.length() && host.charAt(index) != '.') continue;
            if (index == start || index - start > 63 || host.charAt(start) == '-' || host.charAt(index - 1) == '-')
                return false;
            String label = host.substring(start, index);
            numericAddress &= isDecimalNumber(label) || isHexNumber(label);
            for (int offset = start; offset < index; offset++) {
                hasLetter |= Character.isLetter(host.charAt(offset));
            }
            start = index + 1;
        }
        return hasLetter && !numericAddress;
    }

    private static boolean isDecimalNumber(String value) {
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character < '0' || character > '9') return false;
        }
        return !value.isEmpty();
    }

    private static boolean isHexNumber(String value) {
        if (value.length() < 3 || value.charAt(0) != '0'
                || value.charAt(1) != 'x' && value.charAt(1) != 'X') return false;
        for (int index = 2; index < value.length(); index++) {
            char character = value.charAt(index);
            if (!(character >= '0' && character <= '9') && !(character >= 'a' && character <= 'f')
                    && !(character >= 'A' && character <= 'F')) return false;
        }
        return true;
    }

    private static boolean hasWhitespace(String value) {
        for (int offset = 0; offset < value.length();) {
            int cp = value.codePointAt(offset);
            if (Character.isWhitespace(cp) || Character.isSpaceChar(cp)) return true;
            offset += Character.charCount(cp);
        }
        return false;
    }

    private static boolean printable(String value) {
        for (int offset = 0; offset < value.length();) {
            int cp = value.codePointAt(offset);
            int category = Character.getType(cp);
            if (Character.isISOControl(cp) || category == Character.FORMAT || category == Character.SURROGATE
                    || category == Character.LINE_SEPARATOR || category == Character.PARAGRAPH_SEPARATOR) return false;
            offset += Character.charCount(cp);
        }
        return true;
    }
}
