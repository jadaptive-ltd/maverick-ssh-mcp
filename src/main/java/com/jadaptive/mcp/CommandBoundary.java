package com.jadaptive.mcp;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Enforces the persistent-shell command boundary (see the Command Intelligence
 * {@code docs/persistent-shell-boundary.md} design record) before a tool call is verified by a gate
 * that authorises individual commands.
 * <p>
 * The checks are structural only: they stop one assessed string from becoming several shell inputs,
 * stop raw input to unmediated interactive shells, and stop commands from carrying the ExpectShell
 * completion markers. Semantic assessment remains the gate's responsibility.
 */
final class CommandBoundary {

    static final int MAX_COMMAND_CODE_POINTS = 4096;

    /** ExpectShell marker literals; a command must never contain these. */
    static final Set<String> MARKER_LITERALS = Set.of("---BEGIN---", "---END---");

    private static final Set<String> SHELL_COMMAND_TOOLS = Set.of(
            "shell_exec", "shell_execute_and_output", "shell_exec_with_password_prompt", "shell_open_child");

    private static final String SUDO_OPTS = "(?:\\s+-[a-zA-Z]*[uUgCDhpRrT]\\s*[^\\s-]\\S*|\\s+-[a-zA-Z]+|\\s+--\\S+)*";
    private static final String SEGMENT = "(?:^|[;&|(`]|\\$\\()\\s*";
    private static final String NO_COMMAND = "(?![^;&|]*\\s(?:-c|--command|--session-command)\\b)";

    /**
     * Interactive identity switches. These change the identity of a persistent shell and are only permitted
     * through {@code shell_open_child}, which records the hop in the session's privilege chain.
     */
    static final java.util.regex.Pattern IDENTITY_SWITCH = java.util.regex.Pattern.compile("(?m)"
            + SEGMENT + "su\\b" + NO_COMMAND
            + "|" + SEGMENT + "sudo" + SUDO_OPTS + "\\s+-[a-zA-Z]*[si][a-zA-Z]*\\s*(?:$|[;&|)`])"
            + "|" + SEGMENT + "sudo" + SUDO_OPTS + "\\s+su\\b" + NO_COMMAND
            + "|" + SEGMENT + "doas\\s+(?:-\\S+\\s+)*-s\\b");

    private CommandBoundary() {
    }

    /**
     * Checks a tool call against the boundary.
     *
     * @return a refusal reason, or empty when the call is within the boundary
     */
    static Optional<String> check(String toolName, Map<String, Object> args, HandleRegistry registry) {
        Optional<String> violation = checkCommandLength(toolName, args);
        if (violation.isEmpty()) {
            violation = checkStructure(toolName, args, registry);
        }
        if (violation.isPresent() || "shell_open_child".equals(toolName)) {
            return violation;
        }
        String command = commandOf(toolName, args);
        if (command != null && IDENTITY_SWITCH.matcher(command).find()) {
            return Optional.of(toolName + " cannot switch user identity while command mediation is active; use "
                    + "shell_open_child so the identity change is tracked.");
        }
        return Optional.empty();
    }

    static Optional<String> checkCommandLength(String toolName, Map<String, Object> args) {
        return checkCommandLength(toolName, commandOf(toolName, args));
    }

    private static Optional<String> checkCommandLength(String toolName, String command) {
        if (command != null && command.codePointCount(0, command.length()) > MAX_COMMAND_CODE_POINTS) {
            return Optional.of(toolName + " command exceeds the hard limit of " + MAX_COMMAND_CODE_POINTS
                    + " Unicode code points. Upload a script with SFTP and run it by path.");
        }
        return Optional.empty();
    }

    private static String commandOf(String toolName, Map<String, Object> args) {
        if (StandardGatedTool.SSH_EXEC.toolName().equals(toolName) || "shell_open".equals(toolName)) {
            return stringValue(args, "command");
        }
        return SHELL_COMMAND_TOOLS.contains(toolName) ? stringValue(args, "cmd") : null;
    }

    private static Optional<String> checkStructure(String toolName, Map<String, Object> args,
            HandleRegistry registry) {
        if (StandardGatedTool.SSH_EXEC.toolName().equals(toolName)) {
            return checkCommand(toolName, stringValue(args, "command"), true);
        }
        if ("shell_process_request_input".equals(toolName) || "shell_process_inject_secret".equals(toolName)) {
            var process = registry.process(stringValue(args, "processHandle"));
            if (process == null || !process.acceptsSecureInput())
                return Optional.of("Secure Relay requires a running command eligible for input with no other input request pending.");
        }
        if ("shell_process_write".equals(toolName)) {
            return Optional.of("Interactive process input is unavailable while command mediation is active.");
        }
        if (SHELL_COMMAND_TOOLS.contains(toolName)) {
            return checkCommand(toolName, stringValue(args, "cmd"), false);
        }
        return Optional.empty();
    }

    /**
     * Checks a single command string.
     *
     * @param allowLineFeed whether LF may appear (stateless exec channels only)
     */
    static Optional<String> checkCommand(String toolName, String command, boolean allowLineFeed) {
        if (command == null) {
            return Optional.empty();
        }
        Optional<String> lengthViolation = checkCommandLength(toolName, command);
        if (lengthViolation.isPresent()) {
            return lengthViolation;
        }
        for (int i = 0; i < command.length(); i++) {
            char ch = command.charAt(i);
            if (ch == '\t') {
                continue;
            }
            if (ch == '\n' && allowLineFeed) {
                continue;
            }
            if (ch == '\n' || ch == '\r') {
                return Optional.of(toolName + " command must be a single line while command mediation is active.");
            }
            if (Character.isISOControl(ch)) {
                return Optional.of(toolName + " command contains a control character (U+"
                        + String.format("%04X", (int) ch) + ") and is not permitted.");
            }
        }
        for (String marker : MARKER_LITERALS) {
            if (command.contains(marker)) {
                return Optional.of(toolName + " command contains a reserved shell completion marker and is not "
                        + "permitted.");
            }
        }
        return Optional.empty();
    }

    private static String stringValue(Map<String, Object> args, String name) {
        return args.get(name) instanceof String value ? value : null;
    }
}
