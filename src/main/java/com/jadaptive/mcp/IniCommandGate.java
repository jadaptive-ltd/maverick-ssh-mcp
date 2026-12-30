package com.jadaptive.mcp;

import com.sshtools.jini.INI;
import com.sshtools.jini.INIReader;
import com.sshtools.jini.INIParseException;
import com.sshtools.jini.INIReader.DuplicateAction;
import com.sshtools.jini.INIReader.MultiValueMode;
import com.sshtools.jini.INIWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

final class IniCommandGate implements ToolGate {
    enum Mode { open, interactive, strict }

    static final String APPROVAL = "command-approval";
    static final List<String> ACTIONS = List.of("once", "exact", "any", "edit", "reject");
    private static final String WORD = "[A-Za-z0-9_./:+,@%=-]+";
    private static final Pattern DESTINATION = Pattern.compile(
            "[A-Za-z0-9_.-]+@(?:[A-Za-z0-9_.-]+|\\[[0-9A-Fa-f:.]+\\])(?::[0-9]{1,5})?");
    private static final Set<String> COMMANDS = Set.of("ssh_exec", "shell_exec", "shell_execute_and_output",
            "shell_exec_with_password_prompt", "shell_open_child");
    private static final Set<String> SESSION_TOOLS = Set.of("secure_relay_form", "ssh_status", "ssh_close", "shell_open",
            "shell_status", "shell_close", "shell_process_read", "shell_process_status", "shell_process_cancel", "shell_process_request_input",
            "sshteam_register", "sshteam_status", "sshteam_register_poll", "sshteam_revoke_device",
            "ssh_secret_list", "ssh_secret_create", "ssh_secret_delete", "shell_process_inject_secret");

    private static final Pattern IPV6_HEADER = Pattern.compile(
            "(?m)^([ \t]*\\[[A-Za-z0-9_.-]+@)\\[([0-9A-Fa-f:.]+)\\]((?::[0-9]{1,5})?\\][ \t]*)$");
    private static final Pattern ENCODED_IPV6_HEADER = Pattern.compile(
            "(?m)^([ \t]*\\[[A-Za-z0-9_.-]+@)<([0-9A-Fa-f:.]+)>((?::[0-9]{1,5})?\\][ \t]*)$");
    record Approval(String directive, String value, String wildcard) {}

    private final Mode mode;
    private final Path file;
    private SshAuthenticationBroker broker;

    IniCommandGate(Mode mode, Path file) throws IOException {
        this.mode = mode;
        this.file = file.toAbsolutePath().normalize();
        read();
    }

    void setBroker(SshAuthenticationBroker broker) {
        this.broker = broker;
    }

    SshAuthenticationBroker broker() {
        return broker;
    }

    @Override
    public boolean enforcesCommandBoundary() {
        return true;
    }

    @Override
    public Optional<String> verify(GatedTool tool, Map<String, Object> parameters) throws ToolPermissionDenied {
        return verify(tool, parameters, Optional.empty());
    }

    @Override
    public Optional<String> verify(GatedTool tool, Map<String, Object> parameters,
            Optional<ExecutionContext> context) throws ToolPermissionDenied {
        var name = tool.toolName();
        if (SESSION_TOOLS.contains(name)) return Optional.empty();
        try {
            if (name.equals("ssh_connect")) {
                destination((String) parameters.get("username"), (String) parameters.get("host"),
                        Integer.parseInt(parameters.getOrDefault("port", 22).toString()));
                return Optional.empty();
            }
            if (COMMANDS.contains(name) && context.isPresent()) {
                var words = command(name, parameters);
                var target = destination(context.get());
                if (matches(read(), target, words)) return Optional.empty();
                if (mode == Mode.interactive) return Optional.of("Command approval required.");
            }
        } catch (IOException | IllegalArgumentException | ClassCastException failure) {
            throw new ToolPermissionDenied("Invalid command, destination, or policy file.");
        }
        throw new ToolPermissionDenied("Denied by command policy.");
    }

    private static String destination(ExecutionContext context) {
        return destination(context.identity(), context.targetHost(), context.targetPort());
    }

    private static String destination(String user, String host, int port) {
        if (user == null || host == null || port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid policy destination");
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.contains(":") && !host.startsWith("[")) host = "[" + host + "]";
        return normalize(user + "@" + host + ":" + port);
    }

    private static String normalize(String section) {
        section = section.replace('<', '[').replace('>', ']');
        if (!DESTINATION.matcher(section).matches()) throw new IllegalArgumentException("Invalid policy destination");
        int host = section.indexOf('@') + 1;
        int colon = section.lastIndexOf(':');
        int port = colon > Math.max(host, section.indexOf(']')) ? Integer.parseInt(section.substring(colon + 1)) : 22;
        if (port < 1 || port > 65535) throw new IllegalArgumentException("Invalid policy port");
        String address = colon > Math.max(host, section.indexOf(']')) ? section.substring(0, colon) : section;
        return address.substring(0, host) + address.substring(host).toLowerCase(Locale.ROOT)
                + (port == 22 ? "" : ":" + port);
    }

    private synchronized INI read() throws IOException {
        if (mode == Mode.interactive && Files.notExists(file)) return INI.create();
        INI ini;
        var source = Files.readString(file);
        if (ENCODED_IPV6_HEADER.matcher(source).find()) throw new IOException("Invalid IPv6 policy section.");
        try {
            // Jini reads the first closing bracket as the section delimiter.
            String encoded = IPV6_HEADER.matcher(source).replaceAll("$1<$2>$3");
            ini = new INIReader.Builder().withoutNestedSections().withoutGlobalProperties().withoutInlineComments()
                    .withoutStringQuoting().withCaseSensitiveSections()
                    .withDuplicateKeysAction(DuplicateAction.APPEND).withDuplicateSectionAction(DuplicateAction.ABORT)
                    .withMultiValueMode(MultiValueMode.REPEATED_KEY).build().read(encoded);
        } catch (INIParseException invalid) {
            throw new IOException("Invalid command policy INI file.", invalid);
        }
        var seen = new java.util.HashSet<String>();
        for (var entry : ini.sections().entrySet()) {
            String target = entry.getKey().equals("default") ? "default" : normalize(entry.getKey());
            if (!seen.add(target)) throw new IllegalArgumentException("Duplicate policy destination");
            var section = entry.getValue()[0];
            if (!Set.of("allow", "inherit-default", "filesystem", "allow_sftp_path", "tunnel").containsAll(section.keys())) {
                throw new IllegalArgumentException("Unknown command policy setting");
            }
            var inherit = section.getAllOr("inherit-default").orElse(new String[] {"true"});
            if (inherit.length != 1 || !Set.of("true", "false").contains(inherit[0])
                    || target.equals("default") && section.contains("inherit-default")) {
                throw new IllegalArgumentException("Invalid default inheritance");
            }
            for (var rule : rules(section, "allow")) parse(rule, true);
            var filesystem = rules(section, "filesystem");
            if (filesystem.length > 1 || filesystem.length == 1 && !Set.of("yes", "no").contains(filesystem[0])) {
                throw new IllegalArgumentException("Invalid filesystem setting");
            }
            for (var path : rules(section, "allow_sftp_path")) validatePath(path, true);
            for (var endpoint : rules(section, "tunnel")) validateTunnel(endpoint, true);
        }
        return ini;
    }

    private static boolean matches(INI ini, String target, List<String> words) {
        var host = section(ini, target).orElse(null);
        return host != null && allows(host, words)
                || (host == null || !host.getOr("inherit-default").orElse("true").equals("false"))
                        && ini.sectionOr("default").map(defaults -> allows(defaults, words)).orElse(false);
    }

    private static Optional<INI.Section> section(INI ini, String target) {
        return ini.sections().entrySet().stream()
                .filter(entry -> !entry.getKey().equals("default") && normalize(entry.getKey()).equals(target))
                .map(entry -> entry.getValue()[0]).findFirst();
    }

    private static boolean allows(INI.Section section, List<String> words) {
        return Arrays.stream(section.getAllOr("allow").orElse(new String[0]))
                .anyMatch(rule -> matches(parse(rule, true), words));
    }

    private static boolean matches(List<String> rule, List<String> words) {
        for (int i = 0; i < rule.size(); i++) {
            String part = rule.get(i);
            if (part.equals("**")) return true;
            if (i >= words.size()) return false;
            if (part.equals("*") || part.equals(words.get(i))) continue;
            if (!part.startsWith("(") || !Arrays.asList(part.substring(1, part.length() - 1).split("\\|"))
                    .contains(words.get(i))) return false;
        }
        return rule.size() == words.size();
    }

    static List<String> command(String name, Map<String, Object> args) {
        return parse((String) args.get(name.equals("ssh_exec") ? "command" : "cmd"), false);
    }

    private static List<String> parse(String line, boolean pattern) {
        if (line == null || line.isBlank() || line.length() > 4096 || !line.matches("[\\x20-\\x7e\\t]+")) {
            throw new IllegalArgumentException("Invalid command syntax");
        }
        var parts = List.of(line.strip().split("[ \\t]+"));
        if (!parts.getFirst().matches("[A-Za-z0-9_./-]+")) throw new IllegalArgumentException("Invalid executable");
        for (int i = 1; i < parts.size(); i++) {
            String part = parts.get(i);
            if (part.matches(WORD)) continue;
            if (pattern && (part.equals("*") || part.equals("**") && i == parts.size() - 1
                    || part.matches("\\(" + WORD + "(?:\\|" + WORD + ")+\\)"))) continue;
            throw new IllegalArgumentException("Unsupported shell syntax");
        }
        return parts;
    }

    boolean allowsDestination(String user, String host, int port) throws IOException {
        String target = destination(user, host, port);
        var ini = read();
        if (mode == Mode.interactive) return true;
        var local = section(ini, target).orElse(null);
        var defaults = local != null && local.getOr("inherit-default").orElse("true").equals("false")
                ? null : ini.sectionOr("default").orElse(null);
        if (rules(local, "allow").length > 0 || rules(defaults, "allow").length > 0
                || rules(local, "tunnel").length > 0 || rules(defaults, "tunnel").length > 0) return true;
        return filesystemEnabled(local, defaults)
                && ("yes".equals(filesystemFlag(local, defaults))
                        || rules(local, "allow_sftp_path").length > 0 || rules(defaults, "allow_sftp_path").length > 0);
    }

    private static String filesystemFlag(INI.Section host, INI.Section defaults) {
        return (host == null ? Optional.<String>empty() : host.getOr("filesystem"))
                .orElseGet(() -> defaults == null ? "" : defaults.getOr("filesystem").orElse(""));
    }

    private static boolean filesystemEnabled(INI.Section host, INI.Section defaults) {
        return !"no".equals(filesystemFlag(host, defaults));
    }

    static Approval commandApproval(List<String> words) {
        return new Approval("allow", String.join(" ", words), words.getFirst() + " **");
    }

    boolean needsResourceApproval(ExecutionContext context, Approval request) throws IOException, ToolPermissionDenied {
        var ini = read();
        var host = section(ini, destination(context)).orElse(null);
        var defaults = host != null && host.getOr("inherit-default").orElse("true").equals("false")
                ? null : ini.sectionOr("default").orElse(null);
        boolean allowed;
        if (request.directive().equals("allow_sftp_path")) {
            String flag = filesystemFlag(host, defaults);
            if (!filesystemEnabled(host, defaults)) throw new ToolPermissionDenied("Filesystem access is disabled.");
            String[] paths = rules(host, "allow_sftp_path");
            if (paths.length == 0) paths = rules(defaults, "allow_sftp_path");
            allowed = paths.length == 0 ? "yes".equals(flag)
                    : Arrays.stream(paths).anyMatch(rule -> pathMatches(rule, request.value()));
        } else {
            allowed = java.util.stream.Stream.concat(Arrays.stream(rules(host, "tunnel")),
                    Arrays.stream(rules(defaults, "tunnel"))).anyMatch(rule -> tunnelMatches(rule, request.value()));
        }
        if (allowed) return false;
        if (mode == Mode.interactive) return true;
        throw new ToolPermissionDenied("Denied by command policy.");
    }

    private static String[] rules(INI.Section section, String key) {
        return section == null ? new String[0] : section.getAllOr(key).orElse(new String[0]);
    }

    static void validatePath(String path, boolean pattern) {
        if (!path.startsWith("/") || path.codePoints().anyMatch(Character::isISOControl)
                || path.contains("\\") || path.contains("[") || path.contains("]") || path.contains(";") || path.contains("?") || path.contains("#") || path.contains("=")
                || !path.equals(path.strip())
                || Arrays.stream(path.split("/")).anyMatch(p -> p.equals("..") || p.equals("."))
                || path.contains("*") && (!pattern || !path.endsWith("/*")
                        || path.substring(0, path.length() - 1).contains("*"))) {
            throw new IllegalArgumentException("Expected an absolute SFTP path or a directory followed by /*");
        }
    }

    private static boolean pathMatches(String rule, String path) {
        if (!rule.endsWith("/*")) return rule.equals(path);
        String root = rule.substring(0, rule.length() - 2);
        return path.equals(root) || path.startsWith(root + "/");
    }

    static void validateTunnel(String target, boolean pattern) {
        if (!target.matches("[a-zA-Z0-9_.-]+:(?:[0-9]{1,5}|\\*)")) {
            throw new IllegalArgumentException("Invalid tunnel destination");
        }
        String port = target.substring(target.lastIndexOf(':') + 1);
        if (port.equals("*") ? !pattern : Integer.parseInt(port) < 1 || Integer.parseInt(port) > 65535) {
            throw new IllegalArgumentException("Invalid tunnel port");
        }
    }

    private static boolean tunnelMatches(String rule, String target) {
        return rule.equalsIgnoreCase(target) || rule.endsWith(":*")
                && target.toLowerCase(Locale.ROOT).startsWith(rule.substring(0, rule.length() - 1).toLowerCase(Locale.ROOT));
    }

    boolean approve(ExecutionContext context, List<String> words, List<String> answer) throws IOException {
        return approve(context, commandApproval(words), answer);
    }

    boolean approve(ExecutionContext context, Approval request, List<String> answer) throws IOException {
        String rule = switch (answer.getFirst()) {
            case "once" -> null;
            case "exact" -> request.value();
            case "any" -> request.wildcard();
            case "edit" -> answer.get(1).strip();
            default -> throw new IllegalArgumentException("Command rejected");
        };
        if (rule == null) return true;
        boolean matches;
        switch (request.directive()) {
            case "allow" -> matches = matches(parse(rule, true), parse(request.value(), false));
            case "allow_sftp_path" -> {
                validatePath(rule, true);
                matches = pathMatches(rule, request.value());
            }
            case "tunnel" -> {
                validateTunnel(rule, true);
                matches = tunnelMatches(rule, request.value());
            }
            default -> throw new IllegalArgumentException("Unknown policy directive");
        }
        if (!matches) return false;
        save(destination(context), request.directive(), rule);
        return true;
    }

    private synchronized void save(String target, String directive, String rule) throws IOException {
        var parent = file.getParent();
        Files.createDirectories(parent);
        try (var channel = java.nio.channels.FileChannel.open(parent.resolve(file.getFileName() + ".lock"),
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.WRITE);
                var lock = channel.lock()) {
            var ini = read();
            var section = section(ini, target).orElseGet(() -> ini.create(target.replace('[', '<').replace(']', '>')));
            var rules = new ArrayList<>(Arrays.asList(rules(section, directive)));
            if (rules.contains(rule)) return;
            rules.add(rule);
            section.putAll(directive, rules.toArray(String[]::new));
            Path temporary = Files.createTempFile(parent, ".command-policy-", ".tmp");
            try {
                String serialized = new INIWriter.Builder().withMultiValueMode(MultiValueMode.REPEATED_KEY)
                        .build().write(ini);
                Files.writeString(temporary, ENCODED_IPV6_HEADER.matcher(serialized).replaceAll("$1[$2]$3"));
                Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(temporary);
            }
        }
    }
}
