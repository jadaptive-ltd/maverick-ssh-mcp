package com.jadaptive.mcp;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** The authentication directives used by the local policy. */
final class LocalSshConfig {
    private final Path home;
    private final Map<String, String> options;

    private LocalSshConfig(Path home, Map<String, String> options) {
        this.home = home;
        this.options = options;
    }

    static LocalSshConfig read(String host) throws IOException {
        Path home = Path.of(System.getProperty("user.home"));
        Path config = home.resolve(".ssh/config");
        Map<String, String> options = new LinkedHashMap<>();
        if (!Files.isRegularFile(config)) return new LocalSshConfig(home, options);
        boolean selected = true;
        try (var lines = Files.lines(config)) {
            for (String line : (Iterable<String>) lines::iterator) {
                String text = line.split("#", 2)[0].strip();
                if (text.isEmpty()) continue;
                String[] directive = text.split("[\\s=]+", 2);
                if (directive.length != 2) continue;
                String key = directive[0].toLowerCase(Locale.ROOT);
                String value = directive[1].strip();
                if (key.equals("host")) selected = matches(host, value);
                else if (key.equals("match")) selected = false;
                else if (selected) options.putIfAbsent(key, value);
            }
        }
        return new LocalSshConfig(home, options);
    }

    private static boolean matches(String host, String value) {
        boolean matches = false;
        for (String candidate : value.split("\\s+")) {
            boolean negated = candidate.startsWith("!");
            String pattern = negated ? candidate.substring(1) : candidate;
            StringBuilder regex = new StringBuilder();
            for (char character : pattern.toCharArray()) {
                switch (character) {
                    case '*' -> regex.append(".*");
                    case '?' -> regex.append('.');
                    default -> regex.append(Pattern.quote(String.valueOf(character)));
                }
            }
            if (!Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE).matcher(host).matches()) continue;
            if (negated) return false;
            matches = true;
        }
        return matches;
    }

    List<Path> identities() {
        String configured = options.get("identityfile");
        if (configured != null) {
            if (configured.equalsIgnoreCase("none")) return List.of();
            String value = configured.length() >= 2 && configured.charAt(0) == 34
                    && configured.charAt(configured.length() - 1) == 34
                    ? configured.substring(1, configured.length() - 1) : configured;
            Path location = value.startsWith("~/") ? home.resolve(value.substring(2)) : Path.of(value);
            return List.of(location.isAbsolute() ? location : home.resolve(location));
        }
        return List.of("id_ed25519", "id_ecdsa", "id_rsa").stream()
                .map(name -> home.resolve(".ssh").resolve(name)).toList();
    }

    boolean identitiesOnly() {
        return "yes".equalsIgnoreCase(options.get("identitiesonly"));
    }

    List<String> order(List<String> permitted) {
        String preference = options.get("preferredauthentications");
        List<String> preferred = preference == null ? permitted : Arrays.stream(preference.split(","))
                .map(String::strip).flatMap(method -> method.equals("publickey")
                        ? permitted.stream().filter(name -> List.of("publickey", "agent", "teams").contains(name))
                        : java.util.stream.Stream.of(method)).toList();
        return preferred.stream().filter(permitted::contains).filter(this::enabled).distinct().toList();
    }

    private boolean enabled(String provider) {
        return switch (provider) {
            case "publickey", "agent", "teams" -> !"no".equalsIgnoreCase(options.get("pubkeyauthentication"));
            case "password" -> !"no".equalsIgnoreCase(options.get("passwordauthentication"));
            case "keyboard-interactive" -> !"no".equalsIgnoreCase(options.get("kbdinteractiveauthentication"));
            default -> true;
        };
    }
}
