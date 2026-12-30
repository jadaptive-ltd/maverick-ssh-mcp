package com.jadaptive.mcp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

import com.sshtools.client.SshClient;
import com.sshtools.client.sftp.SftpChannel;
import com.sshtools.client.sftp.SftpClient;
import com.sshtools.client.sftp.SftpHandle;
import com.sshtools.client.shell.ExpectShell;
import com.sshtools.common.sftp.SftpFileAttributes;
import com.sshtools.common.sftp.SftpStatusException;

/**
 * Temporarily installs values into an existing interactive shell without sending the values as commands.
 */
public final class ManagedSecretEnvironment implements AutoCloseable {
    private static final Pattern ENVIRONMENT_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
    private static final Set<String> RESERVED_NAMES = Set.of(
            "ARGC", "BASH", "BASHOPTS", "BASHPID", "BASH_ALIASES", "BASH_ARGC", "BASH_ARGV",
            "BASH_ARGV0", "BASH_CMDS", "BASH_COMMAND", "BASH_COMPAT", "BASH_ENV",
            "BASH_EXECUTION_STRING", "BASH_LINENO", "BASH_LOADABLES_PATH", "BASH_REMATCH",
            "BASH_SOURCE", "BASH_SUBSHELL", "BASH_VERSINFO", "BASH_VERSION", "BASH_XTRACEFD",
            "CDPATH", "DIRSTACK", "EPOCHREALTIME", "EPOCHSECONDS", "EUID", "FUNCNAME", "GROUPS",
            "HISTCMD", "HISTCHARS", "HOSTNAME", "HOSTTYPE", "IFS", "LINENO", "MACHTYPE",
            "FPATH", "HOME", "NULLCMD", "OLDPWD", "OPTARG", "OPTERR", "OPTIND", "OSTYPE",
            "PATH", "PIPESTATUS", "PPID",
            "PROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "PS0", "PS1", "PS2", "PS3", "PS4",
            "PWD", "RANDOM", "READNULLCMD", "REPLY", "SECONDS", "SHELLOPTS", "SHLVL", "SRANDOM",
            "STATUS", "UID", "ZDOTDIR", "ZSH_ARGZERO", "ZSH_EVAL_CONTEXT", "ZSH_NAME",
            "ZSH_PATCHLEVEL", "ZSH_SUBSHELL", "ZSH_VERSION", "aliases", "argv", "builtins",
            "cdpath", "commands", "fpath", "functions", "jobstates", "jobtexts", "options",
            "parameters", "path", "pipestatus", "reswords", "signals", "status");
    private static final Set<PosixFilePermission> DIRECTORY_MODE = Set.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> FILE_MODE = Set.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE);

    private final ExpectShell shell;
    private final List<String> restore;
    private final AtomicBoolean closed = new AtomicBoolean();

    private ManagedSecretEnvironment(ExpectShell shell, List<Entry> entries, ShellKind kind) {
        this.shell = shell;
        restore = entries.stream().map(entry -> restoreOne(kind, entry)).toList();
    }

    public static AutoCloseable install(SshClient ssh, ExpectShell shell, Map<String, String> values)
            throws Exception {
        if (ssh == null || shell == null || values == null) {
            throw new IllegalArgumentException("ssh, shell, and values are required");
        }
        var copied = copyAndValidate(values);
        var kind = shellKind(shell);
        rejectUnsafeOptions(shell);
        var entries = prepareEntries(shell, kind, copied);
        int fd = unusedFileDescriptor(shell);

        SftpClient sftp = null;
        SftpHandle handle = null;
        String directory = null;
        String path = null;
        boolean fdOpen = false;
        boolean mutationAttempted = false;
        Exception failure = null;
        try {
            sftp = SftpClient.SftpClientBuilder.create().withClient(ssh).build();
            directory = createPrivateDirectory(sftp);
            path = directory + "/values";
            SftpChannel channel = sftp.getSubsystemChannel();
            var attrs = SftpFileAttributes.SftpFileAttributesBuilder.create()
                    .withType(SftpFileAttributes.SSH_FILEXFER_TYPE_REGULAR)
                    .withPermissions(FILE_MODE)
                    .build();
            handle = channel.openFile(path,
                    SftpChannel.OPEN_CREATE | SftpChannel.OPEN_EXCLUSIVE | SftpChannel.OPEN_WRITE,
                    attrs);
            validateFile(sftp, path);

            executeOk(shell, "exec " + fd + "<" + quote(path));
            fdOpen = true;
            executeOk(shell, ": <&" + fd);

            sftp.rm(path);
            requireNoSuchFile(sftp, path);
            byte[] payload = nulTerminated(entries);
            try {
                for (int offset = 0; offset < payload.length; offset += 16384)
                    handle.write(offset, payload, offset, Math.min(16384, payload.length - offset));
            } finally { java.util.Arrays.fill(payload, (byte) 0); }
            handle.close();
            handle = null;
            sftp.rmdir(directory);
            requireNoSuchFile(sftp, directory);
            directory = null;

            mutationAttempted = true;
            for (Entry entry : entries) executeOk(shell, installOne(kind, fd, entry));
            executeOk(shell, closeOnlyCommand(fd));
            return new ManagedSecretEnvironment(shell, entries, kind);
        } catch (Exception caught) {
            failure = caught;
            if (mutationAttempted || fdOpen) {
                try { shell.close(); } catch (Exception ignored) {}
            }
            closeHandle(handle, failure);
            cleanupFile(sftp, path, failure);
            cleanupDirectory(sftp, directory, failure);
            throw failure;
        } finally {
            if (sftp != null) {
                try {
                    sftp.close();
                } catch (Exception closeFailure) {
                    if (failure != null) {
                        failure.addSuppressed(closeFailure);
                    } else {
                        try { shell.close(); } catch (Exception ignored) {}
                        throw closeFailure;
                    }
                }
            }
        }
    }

    static LinkedHashMap<String, String> copyAndValidate(Map<String, String> values) {
        var copied = new LinkedHashMap<String, String>();
        for (var entry : values.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (name == null || !ENVIRONMENT_NAME.matcher(name).matches() || reserved(name)) {
                throw new IllegalArgumentException("Unsafe environment variable name");
            }
            if (value == null || value.indexOf('\0') >= 0) {
                throw new IllegalArgumentException(
                        "Managed environment values must be non-null and contain no NUL byte");
            }
            copied.put(name, value);
        }
        return copied;
    }

    private static boolean reserved(String name) {
        return RESERVED_NAMES.contains(name) || name.startsWith("BASH_") || name.startsWith("ZSH_")
                || name.startsWith("__mse_");
    }

    private static ShellKind shellKind(ExpectShell shell) throws Exception {
        if (execute(shell, "[[ -n ${BASH_VERSION-} && -z ${ZSH_VERSION-} ]] 2>/dev/null") == 0) {
            return ShellKind.BASH;
        }
        if (execute(shell, "[[ -n ${ZSH_VERSION-} && -z ${BASH_VERSION-} ]] 2>/dev/null") == 0) {
            return ShellKind.ZSH;
        }
        throw new IllegalStateException("Managed secret delivery supports only bash and zsh");
    }

    private static void rejectUnsafeOptions(ExpectShell shell) throws Exception {
        executeOk(shell,
                "case $- in *x*|*v*|*u*|*e*|*a*|*n*) false;; *) :;; esac 2>/dev/null");
    }

    // Keep each request short enough for PTYs with small input buffers.
    private static List<Entry> prepareEntries(ExpectShell shell, ShellKind kind,
            LinkedHashMap<String, String> values) throws Exception {
        List<Entry> entries = new ArrayList<>();
        for (var item : values.entrySet()) {
            String name = item.getKey();
            String prefix = "__mse_" + token();
            String saved = prefix + "_v";
            String state = prefix + "_s";
            String absent = "[[ -z ${" + saved + "+x} && -z ${" + state + "+x} ]]";
            executeOk(shell, absent + " && " + safeScalar(kind, name));
            entries.add(new Entry(name, item.getValue(), state, saved));
        }
        return entries;
    }

    private static String safeScalar(ShellKind kind, String name) {
        if (kind == ShellKind.ZSH)
            return "case ${(t)" + name + "} in ''|scalar|scalar-export) true;; *) false;; esac";
        return "case \"$(builtin declare -p " + name + " 2>/dev/null)\" in "
                + "''|'declare -- " + name + "='*|'declare -x " + name + "='*) true;; *) false;; esac";
    }

    private static int unusedFileDescriptor(ExpectShell shell) throws Exception {
        // Zsh reserves the higher range for internal descriptors.
        for (int fd = 9; fd >= 3; fd--) {
            if (execute(shell, "{ ! : <&" + fd + " && ! : >&" + fd + "; } 2>/dev/null") == 0)
                return fd;
        }
        throw new IllegalStateException("No free file descriptor");
    }

    private static String createPrivateDirectory(SftpClient sftp) throws Exception {
        var attrs = SftpFileAttributes.SftpFileAttributesBuilder.create()
                .withType(SftpFileAttributes.SSH_FILEXFER_TYPE_DIRECTORY)
                .withPermissions(DIRECTORY_MODE)
                .build();
        for (int attempt = 0; attempt < 8; attempt++) {
            String path = "/tmp/.mse-" + token();
            try {
                sftp.getSubsystemChannel().makeDirectory(path, attrs);
                var actual = sftp.stat(path);
                if (!actual.isDirectory() || !actual.hasPermissions()
                        || !actual.permissions().asPermissions().equals(DIRECTORY_MODE)) {
                    cleanupDirectory(sftp, path, new IllegalStateException(
                            "Private SFTP directory attributes did not match 0700"));
                    throw new IllegalStateException("Private SFTP directory attributes did not match 0700");
                }
                return path;
            } catch (SftpStatusException failure) {
                if (failure.getStatus() != SftpStatusException.SSH_FX_FILE_ALREADY_EXISTS) {
                    throw failure;
                }
            }
        }
        throw new IllegalStateException("Could not create a unique private SFTP directory");
    }

    private static void validateFile(SftpClient sftp, String path) throws Exception {
        var actual = sftp.stat(path);
        if (!actual.isFile() || !actual.hasSize() || actual.size().longValue() != 0
                || !actual.hasPermissions()
                || !actual.permissions().asPermissions().equals(FILE_MODE)) {
            throw new IllegalStateException("Private SFTP file attributes did not match regular 0600 and size 0");
        }
    }

    private static void requireNoSuchFile(SftpClient sftp, String path) throws Exception {
        try {
            sftp.stat(path);
            throw new IllegalStateException("Removed private SFTP path still exists");
        } catch (SftpStatusException failure) {
            if (failure.getStatus() != SftpStatusException.SSH_FX_NO_SUCH_FILE) {
                throw new IllegalStateException(
                        "Private SFTP path was not reported as SSH_FX_NO_SUCH_FILE", failure);
            }
        }
    }

    private static byte[] nulTerminated(List<Entry> entries) {
        var bytes = new ByteArrayOutputStream();
        for (var entry : entries) {
            bytes.writeBytes(entry.value().getBytes(StandardCharsets.UTF_8));
            bytes.write(0);
        }
        return bytes.toByteArray();
    }

    private static String exported(ShellKind kind, String name) {
        return kind == ShellKind.BASH
                ? "[[ $(builtin declare -p " + name + " 2>/dev/null) == 'declare -x '* ]]"
                : "[[ ${(t)" + name + "} == scalar-export ]]";
    }

    private static String installOne(ShellKind kind, int fd, Entry e) {
        String n = e.name(), saved = e.saved(), state = e.state();
        return "{ if [[ ${" + n + "+x} == x ]]; then "
                + saved + "=\"${" + n + "}\"; if " + exported(kind,n)
                + "; then " + state + "=2; else " + state + "=1; fi; else "
                + state + "=0; fi; IFS= builtin read -r -d '' " + n + " <&" + fd
                + " && builtin export " + n + " && " + exported(kind,n) + "; } 2>/dev/null";
    }

    private static String restoreOne(ShellKind kind, Entry e) {
        String n = e.name(), saved = e.saved(), state = e.state();
        String same = "[[ \"${" + n + "}\" == \"${" + saved + "}\" ]]";
        String restore = "[[ ${" + saved + "+x} == x ]] && " + n + "=\"${" + saved + "}\"";
        return "{ builtin unset " + n + " && case ${" + state + "-} in "
                + "0) [[ -z ${" + n + "+x} ]];; "
                + "1) " + restore + " && " + same + " && ! " + exported(kind,n) + ";; "
                + "2) " + restore + " && builtin export " + n + " && " + same + " && " + exported(kind,n)
                + ";; *) false;; esac && builtin unset " + state + " " + saved
                + " && [[ -z ${" + state + "+x} && -z ${" + saved + "+x} ]]; } 2>/dev/null";
    }

    private static String closeOnlyCommand(int fd) {
        return "exec " + fd + "<&- && { ! : <&" + fd + "; } 2>/dev/null";
    }

    private static String quote(String value) {
        return "'" + value.replace("'", "'\"'\"'") + "'";
    }

    private static String token() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private static int execute(ExpectShell shell, String command) throws Exception {
        return shell.executeWithExitCode(command);
    }

    private static void executeOk(ExpectShell shell, String command) throws Exception {
        if (execute(shell, command) != 0) {
            throw new IllegalStateException("Shell refused a managed secret environment operation");
        }
    }

    private static void closeHandle(SftpHandle handle, Exception failure) {
        if (handle == null) return;
        try {
            handle.close();
        } catch (Exception closeFailure) {
            failure.addSuppressed(closeFailure);
        }
    }

    private static void cleanupFile(SftpClient sftp, String path, Exception failure) {
        if (sftp == null || path == null) return;
        try {
            sftp.rm(path);
        } catch (SftpStatusException removeFailure) {
            if (removeFailure.getStatus() != SftpStatusException.SSH_FX_NO_SUCH_FILE) {
                failure.addSuppressed(removeFailure);
            }
        } catch (Exception removeFailure) {
            failure.addSuppressed(removeFailure);
        }
    }

    private static void cleanupDirectory(SftpClient sftp, String path, Exception failure) {
        if (sftp == null || path == null) return;
        try {
            sftp.rmdir(path);
        } catch (SftpStatusException removeFailure) {
            if (removeFailure.getStatus() != SftpStatusException.SSH_FX_NO_SUCH_FILE) {
                failure.addSuppressed(removeFailure);
            }
        } catch (Exception removeFailure) {
            failure.addSuppressed(removeFailure);
        }
    }

    @Override
    public void close() throws Exception {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            rejectUnsafeOptions(shell);
            for (String command : restore) executeOk(shell, command);
        } catch (Exception failure) {
            try { shell.close(); } catch (Exception ignored) {}
            throw new IllegalStateException("Managed secret cleanup failed. Discard the shell.", failure);
        }
    }

    private enum ShellKind { BASH, ZSH }

    private record Entry(String name, String value, String state, String saved) {}
}
