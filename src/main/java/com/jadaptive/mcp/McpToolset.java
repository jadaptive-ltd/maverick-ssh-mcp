package com.jadaptive.mcp;

import static com.jadaptive.mcp.McpToolsetHelpers.asJson;
import static com.jadaptive.mcp.McpToolsetHelpers.boolArg;
import static com.jadaptive.mcp.McpToolsetHelpers.defaultString;
import static com.jadaptive.mcp.McpToolsetHelpers.error;
import static com.jadaptive.mcp.McpToolsetHelpers.intArg;
import static com.jadaptive.mcp.McpToolsetHelpers.longArg;
import static com.jadaptive.mcp.McpToolsetHelpers.mapArg;
import static com.jadaptive.mcp.McpToolsetHelpers.ok;
import static com.jadaptive.mcp.McpToolsetHelpers.stringArg;
import static com.jadaptive.mcp.McpToolsetHelpers.tool;
import static com.jadaptive.mcp.McpToolsetHelpers.toolArgs;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.sshtools.client.KeyboardInteractiveAuthenticator;
import com.sshtools.client.PasswordAuthenticator;
import com.sshtools.client.PasswordOverKeyboardInteractiveCallback;
import com.sshtools.client.SessionChannelNG;
import com.sshtools.client.SshClient;
import com.sshtools.client.SshClient.SshClientBuilder;
import com.sshtools.client.scp.ScpClient;
import com.sshtools.client.sftp.SftpChannel;
import com.sshtools.client.sftp.SftpClient;
import com.sshtools.client.sftp.SftpFile;
import com.sshtools.client.sftp.SftpHandle;
import com.sshtools.client.shell.ExpectShell;
import com.sshtools.client.shell.ShellProcess;
import com.sshtools.client.shell.ShellTimeoutException;
import com.sshtools.common.forwarding.ForwardingHandle;
import com.sshtools.common.forwarding.ForwardingPolicy.ForwardingPolicyBuilder;
import com.sshtools.common.forwarding.ForwardingRequest.ForwardingRequestBuilder;
import com.sshtools.common.forwarding.ForwardingRequest.Protocol;
import com.sshtools.common.permissions.UnauthorizedException;
import com.sshtools.common.sftp.PosixPermissions;
import com.sshtools.common.sftp.PosixPermissions.PosixPermissionsBuilder;
import com.sshtools.common.sftp.SftpFileAttributes;
import com.sshtools.common.ssh.RequestFuture;
import com.sshtools.common.ssh.SshException;

import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpServerFeatures.SyncResourceSpecification;
import io.modelcontextprotocol.spec.McpSchema;

final class McpToolset {

    @FunctionalInterface
    private interface ToolExecutor {
        McpSchema.CallToolResult execute(Map<String, Object> args);
    }

    private McpToolset() {
    }

    @SuppressWarnings("unused")
	static void register(McpServer.SyncSpecification<?> spec, HandleRegistry registry, ToolGate toolGate,
            SshTeamService sshTeamService, UpdateService updateService, boolean debugRequests, boolean stdioMode,
            SshConnectionGate sshConnectionGate, boolean scoped, SshAuthenticationBroker authentication) {
        McpToolsetHelpers.debugRequests = debugRequests;
        McpToolsetHelpers.stdioMode = stdioMode;

        spec.toolCall(tool("get_version", "Get the current and latest available Maverick SSH MCP versions.",
                """
                {"type":"object","properties":{}}
                """),
                (exchange, request) -> getVersion(updateService));

        if (!scoped) {
            spec.toolCall(tool("sshteam_register", "Register this MCP runtime as an SSH Team device using OAuth device flow.",
                    """
                    {"type":"object","required":["serverUrl"],"properties":{"serverUrl":{"type":"string"},"clientId":{"type":"string","default":"sshteam-cli"},"scope":{"type":"string","default":"signing"},"deviceName":{"type":"string"},"pollIntervalSeconds":{"type":"integer","default":5},"maxWaitSeconds":{"type":"integer","default":600},"waitForAuthorization":{"type":"boolean","default":false},"ignoreSslTrust":{"type":"boolean","default":false},"setDefault":{"type":"boolean","default":true}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshteamRegister(args, sshTeamService)));

            spec.toolCall(tool("sshteam_status", "List local SSH Team registrations and token state.",
                    """
                    {"type":"object","properties":{"serverUrl":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshteamStatus(args, sshTeamService)));

            spec.toolCall(tool("sshteam_register_poll", "Poll SSH Team OAuth device flow using a previously returned device code.",
                    """
                    {"type":"object","required":["serverUrl","deviceCode"],"properties":{"serverUrl":{"type":"string"},"deviceCode":{"type":"string"},"clientId":{"type":"string","default":"sshteam-cli"},"verificationUri":{"type":"string"},"userCode":{"type":"string"},"pollIntervalSeconds":{"type":"integer","default":5},"maxWaitSeconds":{"type":"integer","default":600},"ignoreSslTrust":{"type":"boolean","default":false},"setDefault":{"type":"boolean","default":true}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshteamRegisterPoll(args, sshTeamService)));

            spec.toolCall(tool("sshteam_revoke_device", "Revoke an SSH Team device by id.",
                    """
                    {"type":"object","required":["deviceId"],"properties":{"serverUrl":{"type":"string"},"deviceId":{"type":"string"},"ignoreSslTrust":{"type":"boolean","default":false}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshteamRevokeDevice(args, sshTeamService)));
        }

        spec.toolCall(tool("ssh_connect", sshConnectionGate == null
                ? "Open an SSH connection and return a handle."
                : "Open an SSH connection using an allowed server alias and username, and return a handle.",
                """
                {"type":"object","required":["host","username"],"additionalProperties":false,"properties":{"host":{"type":"string"},"port":{"type":"integer","default":22},"username":{"type":"string"},"connectTimeoutMs":{"type":"integer","default":30000},"idleConnectionTimeoutSeconds":{"type":"integer","minimum":0},"confirm":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> sshConnect(args, registry, sshTeamService, sshConnectionGate, authentication, exchange.sessionId())));
        for (String operation : List.of("status", "complete", "cancel")) {
            spec.toolCall(tool("ssh_auth_" + operation,
                    "Check or resume an SSH authentication request after the user responds in their terminal.",
                    """
                    {"type":"object","required":["requestId"],"additionalProperties":false,"properties":{"requestId":{"type":"string"}}}
                    """),
                    (exchange, request) -> authenticationResult(authentication, registry, exchange.sessionId(), operation,
                            request.arguments()));
        }

        if (authentication != null) {
            spec.toolCall(tool("expect_sudo", "Run a command with sudo on an open expect shell. If required, complete password entry through the configured interaction provider.",
                    """
                    {"type":"object","required":["expectShellHandle","cmd"],"additionalProperties":false,"properties":{"expectShellHandle":{"type":"string"},"cmd":{"type":"string"},"targetUser":{"type":"string","default":"root"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                            args -> expectShellSudo(args, registry, authentication, exchange.sessionId())));
            spec.toolCall(tool("expect_su", "Open a nested expect shell as another user in the existing terminal. Complete any password prompt through the configured interaction provider.",
                    """
                    {"type":"object","required":["expectShellHandle","targetUser"],"additionalProperties":false,"properties":{"expectShellHandle":{"type":"string"},"targetUser":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                            args -> expectShellSu(args, registry, authentication, exchange.sessionId())));
        }

        spec.toolCall(tool("ssh_status", "Get status for one SSH handle.",
                "{" +
                        "\"type\":\"object\",\"required\":[\"sshHandle\"],\"properties\":{\"sshHandle\":{\"type\":\"string\"}}" +
                        "}"),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshStatus(args, registry)));

        spec.toolCall(tool("ssh_exec",
                "Execute one command using an SSH exec request and wait for completion. Each call is stateless; shell state, environment changes, and working-directory changes are not retained. Include any required directory change in the command, for example: cd foo && ./run.",
                """
                {"type":"object","required":["sshHandle","command"],"properties":{"sshHandle":{"type":"string"},"command":{"type":"string"},"timeoutMs":{"type":"integer","default":30000},"charset":{"type":"string","default":"UTF-8"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sshExec(args, registry)));

        spec.toolCall(tool("ssh_close", "Close an SSH handle.",
                "{" +
                        "\"type\":\"object\",\"required\":[\"sshHandle\"],\"properties\":{\"sshHandle\":{\"type\":\"string\"}}" +
                        "}"),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> closeResult("ssh", registry.closeSsh(stringArg(args, "sshHandle", true)))));

        if (authentication == null && !scoped && (sshConnectionGate == null || sshConnectionGate.allowsUnmanagedIo())) {
            spec.toolCall(tool("socket_open", "Open a local raw TCP socket and return a handle.",
                    """
                    {"type":"object","required":["host","port"],"properties":{"host":{"type":"string"},"port":{"type":"integer"},"connectTimeoutMs":{"type":"integer","default":30000},"options":{"type":"object","properties":{"tcpNoDelay":{"type":"boolean"},"keepAlive":{"type":"boolean"},"reuseAddress":{"type":"boolean"},"oobInline":{"type":"boolean"},"sendBufferSize":{"type":"integer"},"receiveBufferSize":{"type":"integer"},"soTimeoutMs":{"type":"integer"},"lingerSeconds":{"type":"integer"},"trafficClass":{"type":"integer"}}}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketOpen(args, registry)));

            spec.toolCall(tool("socket_status", "Get status and metadata for one socket handle.",
                    """
                    {"type":"object","required":["socketHandle"],"properties":{"socketHandle":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketStatus(args, registry)));

            spec.toolCall(tool("socket_set_options", "Update options on an open socket handle.",
                    """
                    {"type":"object","required":["socketHandle"],"properties":{"socketHandle":{"type":"string"},"options":{"type":"object","properties":{"tcpNoDelay":{"type":"boolean"},"keepAlive":{"type":"boolean"},"reuseAddress":{"type":"boolean"},"oobInline":{"type":"boolean"},"sendBufferSize":{"type":"integer"},"receiveBufferSize":{"type":"integer"},"soTimeoutMs":{"type":"integer"},"lingerSeconds":{"type":"integer"},"trafficClass":{"type":"integer"}}}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketSetOptions(args, registry)));

            spec.toolCall(tool("socket_write", "Write bytes to an open socket handle.",
                    """
                    {"type":"object","required":["socketHandle","data"],"properties":{"socketHandle":{"type":"string"},"data":{"type":"string"},"base64":{"type":"boolean","default":false},"flush":{"type":"boolean","default":true}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketWrite(args, registry)));

            spec.toolCall(tool("socket_read", "Read bytes from an open socket handle.",
                    """
                    {"type":"object","required":["socketHandle"],"properties":{"socketHandle":{"type":"string"},"maxBytes":{"type":"integer","default":8192},"waitMs":{"type":"integer","default":250},"base64":{"type":"boolean","default":false}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketRead(args, registry)));

            spec.toolCall(tool("socket_close", "Close a socket handle.",
                    """
                    {"type":"object","required":["socketHandle"],"properties":{"socketHandle":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                            args -> closeResult("socket", registry.closeSocket(stringArg(args, "socketHandle", true)))));

            spec.toolCall(tool("socket_listen_open", "Open a local listening socket and return a listener handle.",
                    """
                    {"type":"object","required":["bindPort"],"properties":{"bindAddress":{"type":"string","default":"127.0.0.1"},"bindPort":{"type":"integer"},"backlog":{"type":"integer","default":50},"options":{"type":"object","properties":{"reuseAddress":{"type":"boolean"},"receiveBufferSize":{"type":"integer"},"soTimeoutMs":{"type":"integer"}}}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketListenOpen(args, registry)));

            spec.toolCall(tool("socket_listen_accept", "Accept a connection from a listener handle and return a socket handle.",
                    """
                    {"type":"object","required":["socketListenerHandle"],"properties":{"socketListenerHandle":{"type":"string"},"timeoutMs":{"type":"integer","default":30000},"options":{"type":"object","properties":{"tcpNoDelay":{"type":"boolean"},"keepAlive":{"type":"boolean"},"reuseAddress":{"type":"boolean"},"oobInline":{"type":"boolean"},"sendBufferSize":{"type":"integer"},"receiveBufferSize":{"type":"integer"},"soTimeoutMs":{"type":"integer"},"lingerSeconds":{"type":"integer"},"trafficClass":{"type":"integer"}}}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> socketListenAccept(args, registry)));

            spec.toolCall(tool("socket_listen_close", "Close a listener socket handle.",
                    """
                    {"type":"object","required":["socketListenerHandle"],"properties":{"socketListenerHandle":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                            args -> closeResult("socketlistener", registry.closeSocketListener(stringArg(args, "socketListenerHandle", true)))));
        }

        spec.toolCall(tool("shell_open", "Open an interactive shell or legacy exec channel on an SSH connection. Use ssh_exec for a single stateless command.",
                """
                {"type":"object","required":["sshHandle"],"properties":{"sshHandle":{"type":"string"},"pty":{"type":"boolean","default":true},"term":{"type":"string","default":"xterm"},"cols":{"type":"integer","default":120},"rows":{"type":"integer","default":40},"command":{"type":"string"},"timeoutMs":{"type":"integer","default":30000}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> shellOpen(args, registry)));

        spec.toolCall(tool("shell_write", "Write data to an open shell handle.",
                """
                {"type":"object","required":["shellHandle","data"],"properties":{"shellHandle":{"type":"string"},"data":{"type":"string"},"appendNewline":{"type":"boolean","default":true}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> shellWrite(args, registry)));

        spec.toolCall(tool("shell_read", "Read available stdout/stderr bytes from a shell handle.",
                """
                {"type":"object","required":["shellHandle"],"properties":{"shellHandle":{"type":"string"},"maxBytes":{"type":"integer","default":8192},"base64":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> shellRead(args, registry)));

        spec.toolCall(tool("shell_close", "Close a shell handle.",
                "{" +
                        "\"type\":\"object\",\"required\":[\"shellHandle\"],\"properties\":{\"shellHandle\":{\"type\":\"string\"}}" +
                        "}"),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> closeResult("shell", registry.closeShell(stringArg(args, "shellHandle", true)))));

        spec.toolCall(tool("expect_open", "Create an ExpectShell from an existing shell handle and return an expectShellHandle.",
                """
                {"type":"object","required":["shellHandle"],"properties":{"shellHandle":{"type":"string"},"os":{"type":"string"},"startupTimeoutSeconds":{"type":"integer","default":30},"detectSettings":{"type":"boolean","default":true},"encoding":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellOpen(args, registry)));

        spec.toolCall(tool("expect_close", "Close an expectShellHandle.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> registry.nestedExpectShell(stringArg(args, "expectShellHandle", true))
                                ? expectShellExit(args, registry)
                                : closeResult("expectshell", registry.closeExpectShell(
                                        stringArg(args, "expectShellHandle", true)))));

        spec.toolCall(tool("expect_get_character_encoding", "Get the configured character encoding for an expect shell.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellGetCharacterEncoding(args, registry)));

        spec.toolCall(tool("expect_set_character_encoding", "Set the character encoding for an expect shell.",
                """
                {"type":"object","required":["expectShellHandle","characterEncoding"],"properties":{"expectShellHandle":{"type":"string"},"characterEncoding":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellSetCharacterEncoding(args, registry)));

        spec.toolCall(tool("expect_set_shell_init_timeout", "Set the global ExpectShell shell-init timeout (legacy static setting).",
                """
                {"type":"object","required":["timeoutMs"],"properties":{"timeoutMs":{"type":"integer"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, McpToolset::expectShellSetShellInitTimeout));

        spec.toolCall(tool("expect_in_startup", "Check whether the expect shell is still in startup detection mode.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellInStartup(args, registry)));

        spec.toolCall(tool("expect_is_closed", "Check whether an expect shell has been closed.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellIsClosed(args, registry)));

        spec.toolCall(tool("expect_exit", "Exit the current shell and close the expect shell handle.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellExit(args, registry)));

        spec.toolCall(tool("expect_get_newline", "Get the newline sequence used by the remote shell OS profile.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellGetNewline(args, registry)));

        spec.toolCall(tool("expect_execute_with_output", "Execute a command and return command output.",
                """
                {"type":"object","required":["expectShellHandle","cmd"],"properties":{"expectShellHandle":{"type":"string"},"cmd":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellExecuteWithOutput(args, registry)));

        spec.toolCall(tool("expect_execute_with_exit_code", "Execute a command and return its exit code.",
                """
                {"type":"object","required":["expectShellHandle","cmd"],"properties":{"expectShellHandle":{"type":"string"},"cmd":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellExecuteWithExitCode(args, registry)));

        spec.toolCall(tool("expect_execute", "Execute a command without returning output.",
                """
                {"type":"object","required":["expectShellHandle","cmd"],"properties":{"expectShellHandle":{"type":"string"},"cmd":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellExecute(args, registry)));

        spec.toolCall(tool("expect_execute_command", "Execute a command with advanced options and return process status.",
                """
                {"type":"object","required":["expectShellHandle","cmd"],"properties":{"expectShellHandle":{"type":"string"},"cmd":{"type":"string"},"matchPromptMarker":{"type":"boolean","default":false},"consume":{"type":"boolean","default":true},"charset":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellExecuteCommand(args, registry)));

        spec.toolCall(tool("expect_get_num_commands_executed", "Get the number of commands executed through this expect shell.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellGetNumCommandsExecuted(args, registry)));

        spec.toolCall(tool("expect_get_os_type", "Get the legacy OS type code detected by expect shell.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellGetOsType(args, registry)));

        spec.toolCall(tool("expect_get_os_description", "Get the detected OS description for this expect shell.",
                """
                {"type":"object","required":["expectShellHandle"],"properties":{"expectShellHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> expectShellGetOsDescription(args, registry)));

        spec.toolCall(tool("sftp_open", "Open an SFTP client from an SSH handle.",
                """
                {"type":"object","required":["sshHandle"],"properties":{"sshHandle":{"type":"string"},"remotePath":{"type":"string","default":"/"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpOpen(args, registry)));

        spec.toolCall(tool("sftp_close", "Close an SFTP handle.",
                "{" +
                        "\"type\":\"object\",\"required\":[\"sftpHandle\"],\"properties\":{\"sftpHandle\":{\"type\":\"string\"}}" +
                        "}"),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> closeResult("sftp", registry.closeSftp(stringArg(args, "sftpHandle", true)))));

        spec.toolCall(tool("sftp_pwd", "Get the current remote working directory of an SFTP client.",
                """
                {"type":"object","required":["sftpHandle"],"properties":{"sftpHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpPwd(args, registry)));

        spec.toolCall(tool("sftp_cd", "Change the current remote working directory of an SFTP client.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpCd(args, registry)));

        spec.toolCall(tool("sftp_ls", "List files in a remote directory.",
                """
                {"type":"object","required":["sftpHandle"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"filter":{"type":"string"},"regexFilter":{"type":"boolean","default":false},"maximumFiles":{"type":"integer","default":0}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpLs(args, registry)));

        spec.toolCall(tool("sftp_stat", "Get attributes of a remote file or directory.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"followLink":{"type":"boolean","default":true}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpStat(args, registry)));

        spec.toolCall(tool("sftp_mkdir", "Create a remote directory.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"parents":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpMkdir(args, registry)));

        spec.toolCall(tool("sftp_rmdir", "Remove a remote directory.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpRmdir(args, registry)));

        spec.toolCall(tool("sftp_rm", "Remove a remote file or directory tree.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"recursive":{"type":"boolean","default":false},"force":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpRm(args, registry)));

        spec.toolCall(tool("sftp_rename", "Rename a remote file or directory.",
                """
                {"type":"object","required":["sftpHandle","oldPath","newPath"],"properties":{"sftpHandle":{"type":"string"},"oldPath":{"type":"string"},"newPath":{"type":"string"},"posix":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpRename(args, registry)));

        spec.toolCall(tool("sftp_symlink", "Create a symbolic link on the remote server.",
                """
                {"type":"object","required":["sftpHandle","target","linkPath"],"properties":{"sftpHandle":{"type":"string"},"target":{"type":"string"},"linkPath":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpSymlink(args, registry)));

        spec.toolCall(tool("sftp_chmod", "Change permissions of a remote file or directory.",
                """
                {"type":"object","required":["sftpHandle","path","permissions"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"permissions":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpChmod(args, registry)));

        spec.toolCall(tool("sftp_chown", "Change owner/group of a remote file or directory.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"owner":{"type":"string"},"group":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpChown(args, registry)));

        spec.toolCall(tool("sftp_file_open", "Open a remote file for random access and return an SFTP file handle.",
                """
                {"type":"object","required":["sftpHandle","path"],"properties":{"sftpHandle":{"type":"string"},"path":{"type":"string"},"read":{"type":"boolean","default":true},"write":{"type":"boolean","default":false},"create":{"type":"boolean","default":false},"truncate":{"type":"boolean","default":false},"append":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpFileOpen(args, registry)));

        spec.toolCall(tool("sftp_file_read", "Read bytes from an open SFTP file handle at a given offset.",
                """
                {"type":"object","required":["sftpFileHandle","offset","length"],"properties":{"sftpFileHandle":{"type":"string"},"offset":{"type":"integer"},"length":{"type":"integer"},"base64":{"type":"boolean","default":false}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpFileRead(args, registry)));

        spec.toolCall(tool("sftp_file_write", "Write bytes to an open SFTP file handle at a given offset.",
                """
                {"type":"object","required":["sftpFileHandle","offset","data"],"properties":{"sftpFileHandle":{"type":"string"},"offset":{"type":"integer"},"data":{"type":"string"},"base64":{"type":"boolean","default":true}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> sftpFileWrite(args, registry)));

        spec.toolCall(tool("sftp_file_close", "Close an SFTP file handle.",
                """
                {"type":"object","required":["sftpFileHandle"],"properties":{"sftpFileHandle":{"type":"string"}}}
                """),
                (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                        args -> closeResult("sftpfile", registry.closeSftpFile(stringArg(args, "sftpFileHandle", true)))));

        if (authentication == null && !scoped && (sshConnectionGate == null || sshConnectionGate.allowsUnmanagedIo())) {
            spec.toolCall(tool("tunnel_open_local", "Open a local tunnel and return a handle.",
                    """
                    {"type":"object","required":["sshHandle","bindAddress","bindPort","destinationAddress","destinationPort"],"properties":{"sshHandle":{"type":"string"},"protocol":{"type":"string","enum":["tcp","unix"],"default":"tcp"},"bindAddress":{"type":"string"},"bindPort":{"type":"integer"},"destinationAddress":{"type":"string"},"destinationPort":{"type":"integer"},"bindPath":{"type":"string"},"destinationPath":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> tunnelOpenLocal(args, registry)));

            spec.toolCall(tool("tunnel_open_remote", "Open a remote tunnel and return a handle.",
                    """
                    {"type":"object","required":["sshHandle","bindAddress","bindPort","destinationAddress","destinationPort"],"properties":{"sshHandle":{"type":"string"},"protocol":{"type":"string","enum":["tcp","unix"],"default":"tcp"},"bindAddress":{"type":"string"},"bindPort":{"type":"integer"},"destinationAddress":{"type":"string"},"destinationPort":{"type":"integer"},"bindPath":{"type":"string"},"destinationPath":{"type":"string"}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> tunnelOpenRemote(args, registry)));

            spec.toolCall(tool("tunnel_close", "Close a tunnel handle.",
                    "{" +
                            "\"type\":\"object\",\"required\":[\"tunnelHandle\"],\"properties\":{\"tunnelHandle\":{\"type\":\"string\"}}" +
                            "}"),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request,
                            args -> closeResult("tunnel", registry.closeTunnel(stringArg(args, "tunnelHandle", true)))));
        }

        if (authentication == null && !scoped && (sshConnectionGate == null || sshConnectionGate.allowsUnmanagedIo())) {
            spec.toolCall(tool("scp_copy_to", "Upload files to a remote host using legacy SCP via an SSH handle.",
                    """
                    {"type":"object","required":["sshHandle","localPath","remotePath"],"properties":{"sshHandle":{"type":"string"},"localPath":{"type":"string"},"remotePath":{"type":"string"},"recursive":{"type":"boolean","default":false}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> scpCopyTo(args, registry)));

            spec.toolCall(tool("scp_copy_from", "Download files from a remote host using legacy SCP via an SSH handle.",
                    """
                    {"type":"object","required":["sshHandle","remotePath","localPath"],"properties":{"sshHandle":{"type":"string"},"remotePath":{"type":"string"},"localPath":{"type":"string"},"recursive":{"type":"boolean","default":false}}}
                    """),
                    (exchange, request) -> runGated(toolGate, registry, exchange.sessionId(), request, args -> scpCopyFrom(args, registry)));
        }

        spec.resources(
                new SyncResourceSpecification(
                        McpSchema.Resource.builder()
                                .uri("mcp://maverick/handles")
                                .name("Maverick Handle Registry")
                                .description("Current SSH/SFTP/shell/expect-shell/tunnel handles and status")
                                .mimeType("application/json")
                                .build(),
                        (exchange, request) -> new McpSchema.ReadResourceResult(
                                List.of(new McpSchema.TextResourceContents(
                                        request.uri(),
                                        "application/json",
                                        asJson(registry.snapshot(exchange.sessionId()))))))
                );
        
        if (!scoped) {
            ServiceLoader.load(McpToolsetExtensions.class).forEach(extension -> extension.register(spec, registry, toolGate, sshTeamService));
        }
	}
    
    static McpSchema.CallToolResult getVersion(UpdateService updateService) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("currentVersion", updateService.currentVersion());
        payload.put("availableVersion", updateService.availableVersion());
        return ok(payload);
    }
    
    private static McpSchema.CallToolResult sshConnect(Map<String, Object> args, HandleRegistry registry,
            SshTeamService teams, SshConnectionGate gate, SshAuthenticationBroker broker, String owner) {
        try {
            String host = stringArg(args, "host", true);
            int port = intArg(args, "port", 22);
            String username = stringArg(args, "username", true);
            int timeout = intArg(args, "connectTimeoutMs", 30_000);
            Integer idleTimeout = args.containsKey("idleConnectionTimeoutSeconds")
                    ? intArg(args, "idleConnectionTimeoutSeconds", 0) : null;
            if (owner == null || host.isBlank() || username.isBlank()
                    || host.codePoints().anyMatch(Character::isISOControl)
                    || username.codePoints().anyMatch(Character::isISOControl)
                    || port < 1 || port > 65535 || timeout < 1 || timeout > 60_000
                    || idleTimeout != null && idleTimeout < 0) return error("Invalid SSH destination or timeout.");
            SshConnectionGate.Target target = gate == null ? null
                    : gate.authorize(host, args.containsKey("port") ? port : null, username);
            if (gate != null && target == null) return error("SSH connection denied by node policy");
            String destination = target == null ? host : target.host();
            int destinationPort = target == null ? port : target.port();
            var builder = SshClientBuilder.create().withTarget(destination, destinationPort)
                    .withUsername(username).withConnectTimeout(Duration.ofMillis(timeout));
            if (gate == null) builder.withPolicies(ForwardingPolicyBuilder.create().allowAll().build());
            if (broker == null) {
                var connection = MaverickSshAuthentication.connect(builder, destination, destinationPort,
                        target, teams, null, idleTimeout);
                if (!connection.isAuthenticated()) {
                    connection.close();
                    return error("SSH authentication failed.");
                }
                return ok(sshConnectPayload(registry, connection, false, false, false));
            }
            var request = broker.start(owner, destination, destinationPort, username, interaction ->
                    MaverickSshAuthentication.connect(builder, destination, destinationPort,
                            target, teams, interaction, idleTimeout));
            request.initial();
            return ok(request.complete(registry));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return error("SSH connection request interrupted.");
        } catch (Exception exception) {
            return error("SSH connection denied or failed. Check local policy and known_hosts.");
        }
    }

    private static McpSchema.CallToolResult authenticationResult(SshAuthenticationBroker broker,
            HandleRegistry registry, String owner, String operation, Map<String, Object> args) {
        if (broker == null || args == null || args.size() != 1 || !(args.get("requestId") instanceof String id)) {
            return error("Authentication request unavailable.");
        }
        var request = broker.get(id, owner);
        if (request == null) return error("Authentication request unavailable.");
        if (operation.equals("cancel")) request.fail("cancelled");
        return ok(operation.equals("complete") ? request.complete(registry) : request.publicStatus());
    }

    private static void applyIdleConnectionTimeout(SshClientBuilder builder,
            Integer idleConnectionTimeoutSeconds) {
        if (idleConnectionTimeoutSeconds != null) {
            builder.onConfigure(context ->
                    context.setIdleConnectionTimeoutSeconds(idleConnectionTimeoutSeconds));
        }
    }

    private static Map<String, Object> sshConnectPayload(HandleRegistry registry, SshClient client, boolean sshTeamEnabled,
            boolean sshTeamCertAttempted, boolean fallbackUsed) {
        String handle = registry.registerSsh(client);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sshHandle", handle);
        payload.put("host", client.getHost());
        payload.put("port", client.getPort());
        payload.put("authenticated", client.isAuthenticated());
        payload.put("remotePublicKeys", client.getRemotePublicKeys());
        payload.put("sshTeamAttempted", sshTeamEnabled);
        payload.put("sshTeamCertAttempted", sshTeamCertAttempted);
        payload.put("fallbackAuthenticationUsed", fallbackUsed);
        return payload;
    }

    static boolean shouldRetryWithoutSshTeam(boolean fallbackAuthentication, boolean sshTeamCertAttempted, Throwable failure) {
        return fallbackAuthentication && sshTeamCertAttempted && isAuthenticationFailure(failure);
    }

    static boolean isAuthenticationFailure(Throwable failure) {
        Throwable current = failure;
        while (current != null) {
            String message = current.getMessage();
            if (message != null) {
                String normalized = message.toLowerCase();
                if (normalized.contains("authentication failed")
                        || normalized.contains("permission denied")
                        || (normalized.contains("auth") && normalized.contains("fail"))) {
                    return true;
                }
            }
            current = current.getCause();
        }
        return false;
    }

    private static McpSchema.CallToolResult sshteamRegister(Map<String, Object> args, SshTeamService sshTeamService) {
        try {
            String serverUrl = stringArg(args, "serverUrl", true);
            String clientId = defaultString(stringArg(args, "clientId", false), "sshteam-cli");
            String scope = defaultString(stringArg(args, "scope", false), "signing");
            String deviceName = stringArg(args, "deviceName", false);
            int pollIntervalSeconds = intArg(args, "pollIntervalSeconds", 5);
            int maxWaitSeconds = intArg(args, "maxWaitSeconds", 600);
            boolean waitForAuthorization = boolArg(args, "waitForAuthorization", false);
            boolean ignoreSslTrust = boolArg(args, "ignoreSslTrust", false);
            boolean setDefault = boolArg(args, "setDefault", true);

            SshTeamService.RegistrationResult result = sshTeamService.register(
                    serverUrl,
                    clientId,
                    scope,
                    deviceName,
                    pollIntervalSeconds,
                    maxWaitSeconds,
                    waitForAuthorization,
                    ignoreSslTrust,
                    setDefault);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("status", result.status);
            payload.put("server", result.server);
            payload.put("verificationUri", result.verificationUri);
            payload.put("userCode", result.userCode);
            payload.put("deviceCode", result.deviceCode);
            payload.put("message", result.message);
            if (result.accessTokenExpiresAt != null) {
                payload.put("accessTokenExpiresAt", result.accessTokenExpiresAt);
            }
            if (result.keyId != null) {
                payload.put("keyId", result.keyId);
            }
            if (result.defaultServerUpdated != null) {
                payload.put("defaultServerUpdated", result.defaultServerUpdated);
            }
            return ok(payload);
        }
        catch (Exception e) {
            return error("sshteam_register failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sshteamStatus(Map<String, Object> args, SshTeamService sshTeamService) {
        try {
            String serverUrl = stringArg(args, "serverUrl", false);
            List<Map<String, Object>> registrations = sshTeamService.listRegistrations(serverUrl);
            return ok(Map.of("registrations", registrations));
        }
        catch (Exception e) {
            return error("sshteam_status failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sshteamRegisterPoll(Map<String, Object> args, SshTeamService sshTeamService) {
        try {
            String serverUrl = stringArg(args, "serverUrl", true);
            String deviceCode = stringArg(args, "deviceCode", true);
            String clientId = defaultString(stringArg(args, "clientId", false), "sshteam-cli");
            String verificationUri = stringArg(args, "verificationUri", false);
            String userCode = stringArg(args, "userCode", false);
            int pollIntervalSeconds = intArg(args, "pollIntervalSeconds", 5);
            int maxWaitSeconds = intArg(args, "maxWaitSeconds", 600);
            boolean ignoreSslTrust = boolArg(args, "ignoreSslTrust", false);
            boolean setDefault = boolArg(args, "setDefault", true);

            SshTeamService.RegistrationResult result = sshTeamService.pollRegistration(
                    serverUrl,
                    clientId,
                    deviceCode,
                    verificationUri,
                    userCode,
                    pollIntervalSeconds,
                    maxWaitSeconds,
                    ignoreSslTrust,
                    setDefault);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("status", result.status);
            payload.put("server", result.server);
            payload.put("verificationUri", result.verificationUri);
            payload.put("userCode", result.userCode);
            payload.put("deviceCode", result.deviceCode);
            payload.put("message", result.message);
            if (result.accessTokenExpiresAt != null) {
                payload.put("accessTokenExpiresAt", result.accessTokenExpiresAt);
            }
            if (result.keyId != null) {
                payload.put("keyId", result.keyId);
            }
            if (result.defaultServerUpdated != null) {
                payload.put("defaultServerUpdated", result.defaultServerUpdated);
            }
            return ok(payload);
        }
        catch (Exception e) {
            return error("sshteam_register_poll failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sshteamRevokeDevice(Map<String, Object> args, SshTeamService sshTeamService) {
        try {
            String serverUrl = stringArg(args, "serverUrl", false);
            String deviceId = stringArg(args, "deviceId", true);
            boolean ignoreSslTrust = boolArg(args, "ignoreSslTrust", false);
            int status = sshTeamService.revokeDevice(serverUrl, ignoreSslTrust, deviceId);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("deviceId", deviceId);
            payload.put("httpStatus", status);
            payload.put("revoked", status == 204);
            if (status == 404) {
                payload.put("message", "Device not found.");
            }
            else if (status != 204) {
                payload.put("message", "Unexpected revoke status from server.");
            }
            return ok(payload);
        }
        catch (Exception e) {
            return error("sshteam_revoke_device failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sshStatus(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }
        SshClient client = ssh.get();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sshHandle", sshHandle);
        payload.put("connected", client.isConnected());
        payload.put("authenticated", client.isAuthenticated());
        payload.put("host", client.getHost());
        payload.put("port", client.getPort());
        payload.put("remoteIdentification", client.getRemoteIdentification());
        return ok(payload);
    }

    private static McpSchema.CallToolResult socketOpen(Map<String, Object> args, HandleRegistry registry) {
        try {
            String host = stringArg(args, "host", true);
            int port = intArg(args, "port", -1);
            if (port < 0 || port > 65535) {
                return error("socket_open requires port in range 0..65535");
            }
            int connectTimeoutMs = intArg(args, "connectTimeoutMs", 30000);

            Map<String, Object> options = mapArg(args, "options");

            Socket socket = new Socket();
            applySocketOptions(socket, options);
            socket.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            applySocketOptions(socket, options);

            String socketHandle = registry.registerSocket(socket);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("socketHandle", socketHandle);
            payload.put("host", host);
            payload.put("port", port);
            payload.put("connected", socket.isConnected());
            payload.put("localAddress", socket.getLocalAddress().getHostAddress());
            payload.put("localPort", socket.getLocalPort());
            return ok(payload);
        }
        catch (Exception e) {
            return error("socket_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult socketStatus(Map<String, Object> args, HandleRegistry registry) {
        String socketHandle = stringArg(args, "socketHandle", true);
        Optional<Socket> socket = registry.socket(socketHandle);
        if (socket.isEmpty()) {
            return error("Unknown socketHandle: " + socketHandle);
        }

        Socket value = socket.get();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("socketHandle", socketHandle);
        payload.put("connected", value.isConnected());
        payload.put("closed", value.isClosed());
        payload.put("inputShutdown", value.isInputShutdown());
        payload.put("outputShutdown", value.isOutputShutdown());
        payload.put("localAddress", value.getLocalAddress().getHostAddress());
        payload.put("localPort", value.getLocalPort());
        if (value.getInetAddress() != null) {
            payload.put("remoteAddress", value.getInetAddress().getHostAddress());
            payload.put("remotePort", value.getPort());
        }
        return ok(payload);
    }

    private static McpSchema.CallToolResult socketSetOptions(Map<String, Object> args, HandleRegistry registry) {
        String socketHandle = stringArg(args, "socketHandle", true);
        Optional<Socket> socket = registry.socket(socketHandle);
        if (socket.isEmpty()) {
            return error("Unknown socketHandle: " + socketHandle);
        }

        try {
            Map<String, Object> options = mapArg(args, "options");
            applySocketOptions(socket.get(), options);
            return ok(Map.of("socketHandle", socketHandle, "updated", true));
        }
        catch (Exception e) {
            return error("socket_set_options failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult socketWrite(Map<String, Object> args, HandleRegistry registry) {
        String socketHandle = stringArg(args, "socketHandle", true);
        String data = stringArg(args, "data", true);
        boolean base64 = boolArg(args, "base64", false);
        boolean flush = boolArg(args, "flush", true);

        Optional<Socket> socket = registry.socket(socketHandle);
        if (socket.isEmpty()) {
            return error("Unknown socketHandle: " + socketHandle);
        }

        try {
            byte[] bytes = base64 ? Base64.getDecoder().decode(data) : data.getBytes(StandardCharsets.UTF_8);
            OutputStream output = socket.get().getOutputStream();
            output.write(bytes);
            if (flush) {
                output.flush();
            }
            return ok(Map.of("socketHandle", socketHandle, "bytesWritten", bytes.length));
        }
        catch (Exception e) {
            return error("socket_write failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult socketRead(Map<String, Object> args, HandleRegistry registry) {
        String socketHandle = stringArg(args, "socketHandle", true);
        int maxBytes = intArg(args, "maxBytes", 8192);
        int waitMs = intArg(args, "waitMs", 250);
        boolean base64 = boolArg(args, "base64", false);

        Optional<Socket> socket = registry.socket(socketHandle);
        if (socket.isEmpty()) {
            return error("Unknown socketHandle: " + socketHandle);
        }
        if (maxBytes <= 0) {
            return error("socket_read requires maxBytes > 0");
        }

        try {
            Socket value = socket.get();
            byte[] buffer = new byte[maxBytes];
            int previousTimeout = value.getSoTimeout();
            int read = 0;
            boolean eof = false;
            boolean timedOut = false;

            try {
                value.setSoTimeout(Math.max(0, waitMs));
                read = value.getInputStream().read(buffer, 0, maxBytes);
                if (read < 0) {
                    read = 0;
                    eof = true;
                }
            }
            catch (SocketTimeoutException e) {
                timedOut = true;
            }
            finally {
                value.setSoTimeout(previousTimeout);
            }

            byte[] data = read == 0 ? new byte[0] : java.util.Arrays.copyOf(buffer, read);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("socketHandle", socketHandle);
            payload.put("bytesRead", read);
            payload.put("timedOut", timedOut);
            payload.put("eof", eof);
            if (base64) {
                payload.put("data", Base64.getEncoder().encodeToString(data));
                payload.put("encoding", "base64");
            }
            else {
                payload.put("data", new String(data, StandardCharsets.UTF_8));
                payload.put("encoding", "utf-8");
            }
            return ok(payload);
        }
        catch (Exception e) {
            return error("socket_read failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult socketListenOpen(Map<String, Object> args, HandleRegistry registry) {
        try {
            String bindAddress = defaultString(stringArg(args, "bindAddress", false), "127.0.0.1");
            int bindPort = intArg(args, "bindPort", -1);
            if (bindPort < 0 || bindPort > 65535) {
                return error("socket_listen_open requires bindPort in range 0..65535");
            }
            int backlog = intArg(args, "backlog", 50);

            Map<String, Object> options = mapArg(args, "options");

            ServerSocket listener = new ServerSocket();
            applyServerSocketOptions(listener, options);
            listener.bind(new InetSocketAddress(bindAddress, bindPort), backlog);

            String socketListenerHandle = registry.registerSocketListener(listener);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("socketListenerHandle", socketListenerHandle);
            payload.put("bindAddress", listener.getInetAddress().getHostAddress());
            payload.put("bindPort", listener.getLocalPort());
            payload.put("backlog", backlog);
            return ok(payload);
        }
        catch (Exception e) {
            return error("socket_listen_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult socketListenAccept(Map<String, Object> args, HandleRegistry registry) {
        String socketListenerHandle = stringArg(args, "socketListenerHandle", true);
        int timeoutMs = intArg(args, "timeoutMs", 30000);

        Optional<ServerSocket> listener = registry.socketListener(socketListenerHandle);
        if (listener.isEmpty()) {
            return error("Unknown socketListenerHandle: " + socketListenerHandle);
        }

        try {
            ServerSocket server = listener.get();
            int previousTimeout = server.getSoTimeout();
            try {
                server.setSoTimeout(Math.max(0, timeoutMs));
                Socket socket = server.accept();
                applySocketOptions(socket, mapArg(args, "options"));

                String socketHandle = registry.registerSocket(socket);
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("socketListenerHandle", socketListenerHandle);
                payload.put("accepted", true);
                payload.put("socketHandle", socketHandle);
                payload.put("remoteAddress", socket.getInetAddress().getHostAddress());
                payload.put("remotePort", socket.getPort());
                payload.put("localAddress", socket.getLocalAddress().getHostAddress());
                payload.put("localPort", socket.getLocalPort());
                return ok(payload);
            }
            catch (SocketTimeoutException e) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("socketListenerHandle", socketListenerHandle);
                payload.put("accepted", false);
                payload.put("message", "Accept timed out.");
                return ok(payload);
            }
            finally {
                server.setSoTimeout(previousTimeout);
            }
        }
        catch (Exception e) {
            return error("socket_listen_accept failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult shellOpen(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }
        if (!ssh.get().isConnected()) {
            return error("SSH handle is closed or disconnected; open a new SSH connection: " + sshHandle);
        }

        int timeout = intArg(args, "timeoutMs", 30000);
        boolean pty = boolArg(args, "pty", true);
        String term = defaultString(stringArg(args, "term", false), "xterm");
        int cols = intArg(args, "cols", 120);
        int rows = intArg(args, "rows", 40);
        String command = stringArg(args, "command", false);
        
        try {
            
            SessionChannelNG channel = ssh.get().openSessionChannel(timeout, false);
            if (pty) {
                RequestFuture ptyFuture = channel.allocatePseudoTerminal(term, cols, rows).waitFor(timeout);
                if (!ptyFuture.isDoneAndSuccess()) {
                    channel.close();
                    return error("PTY request failed.");
                }
            }

            RequestFuture startFuture = (command == null || command.isBlank())
                    ? channel.startShell().waitFor(timeout)
                    : channel.executeCommand(command).waitFor(timeout);

            if (!startFuture.isDoneAndSuccess()) {
                channel.close();
                return error("Shell/exec start request failed.");
            }

            String shellHandle = registry.registerShell(channel, sshHandle, command == null || command.isBlank());
            Map<String, Object> payload = Map.of(
                    "shellHandle", shellHandle,
                    "sshHandle", sshHandle,
                    "mode", (command == null || command.isBlank()) ? "shell" : "exec");
            return ok(payload);
        }
        catch (Exception e) {
            return error("shell_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sshExec(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        String command = stringArg(args, "command", true);
        int timeoutMs = intArg(args, "timeoutMs", 30000);
        if (timeoutMs <= 0) {
            return error("ssh_exec requires timeoutMs > 0");
        }

        Charset charset;
        try {
            charset = Charset.forName(defaultString(stringArg(args, "charset", false), "UTF-8"));
        }
        catch (Exception e) {
            return error("ssh_exec invalid charset: " + e.getMessage());
        }

        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        SessionChannelNG channel = null;
        ExecutorService outputReader = null;
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        try {
            channel = ssh.get().openSessionChannel(timeoutMs, false);
            RequestFuture future = channel.executeCommand(command, charset.name())
                    .waitFor(remainingTimeoutMs(deadline));
            if (!future.isDoneAndSuccess()) {
                return error("SSH exec request failed.");
            }

            outputReader = Executors.newFixedThreadPool(2);
            SessionChannelNG execChannel = channel;
            Future<byte[]> stdout = outputReader.submit(() -> execChannel.getInputStream().readAllBytes());
            Future<byte[]> stderr = outputReader.submit(() -> execChannel.getStderrStream().readAllBytes());

            long remaining = remainingTimeoutMs(deadline);
            byte[] stdoutBytes = stdout.get(remaining, TimeUnit.MILLISECONDS);
            remaining = remainingTimeoutMs(deadline);
            byte[] stderrBytes = stderr.get(remaining, TimeUnit.MILLISECONDS);

            int exitCode = channel.getExitCode();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("sshHandle", sshHandle);
            payload.put("command", command);
            payload.put("mode", "exec");
            payload.put("stateful", false);
            payload.put("stdout", new String(stdoutBytes, charset));
            payload.put("stderr", new String(stderrBytes, charset));
            payload.put("exitCode", exitCode);
            payload.put("succeeded", exitCode == 0);
            return ok(payload);
        }
        catch (TimeoutException e) {
            return error("ssh_exec timed out after " + timeoutMs + " ms.");
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return error("ssh_exec interrupted.");
        }
        catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            return error("ssh_exec failed: " + cause.getMessage());
        }
        catch (Exception e) {
            return error("ssh_exec failed: " + e.getMessage());
        }
        finally {
            if (channel != null) {
                channel.close();
            }
            if (outputReader != null) {
                outputReader.shutdownNow();
            }
        }
    }

    private static long remainingTimeoutMs(long deadlineNanos) {
        return Math.max(1, TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()));
    }

    private static McpSchema.CallToolResult shellWrite(Map<String, Object> args, HandleRegistry registry) {
        String shellHandle = stringArg(args, "shellHandle", true);
        String data = stringArg(args, "data", true);
        boolean appendNewline = boolArg(args, "appendNewline", true);

        Optional<SessionChannelNG> shell = registry.shell(shellHandle);
        if (shell.isEmpty()) {
            return error("Unknown shellHandle: " + shellHandle);
        }

        try {
            byte[] bytes = appendNewline ? (data + "\n").getBytes(StandardCharsets.UTF_8) : data.getBytes(StandardCharsets.UTF_8);
            shell.get().getOutputStream().write(bytes);
            shell.get().getOutputStream().flush();
            return ok(Map.of("shellHandle", shellHandle, "bytesWritten", bytes.length));
        }
        catch (IOException e) {
            return error("shell_write failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult shellRead(Map<String, Object> args, HandleRegistry registry) {
        String shellHandle = stringArg(args, "shellHandle", true);
        int maxBytes = intArg(args, "maxBytes", 8192);
        boolean base64 = boolArg(args, "base64", false);

        Optional<SessionChannelNG> shell = registry.shell(shellHandle);
        if (shell.isEmpty()) {
            return error("Unknown shellHandle: " + shellHandle);
        }

        try {
            byte[] stdout = readAvailable(shell.get().getInputStream(), maxBytes);
            byte[] stderr = readAvailable(shell.get().getStderrStream(), maxBytes);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("shellHandle", shellHandle);
            payload.put("stdoutBytes", stdout.length);
            payload.put("stderrBytes", stderr.length);

            if (base64) {
                payload.put("stdout", Base64.getEncoder().encodeToString(stdout));
                payload.put("stderr", Base64.getEncoder().encodeToString(stderr));
                payload.put("encoding", "base64");
            }
            else {
                payload.put("stdout", new String(stdout, StandardCharsets.UTF_8));
                payload.put("stderr", new String(stderr, StandardCharsets.UTF_8));
                payload.put("encoding", "utf-8");
            }

            return ok(payload);
        }
        catch (IOException e) {
            return error("shell_read failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellOpen(Map<String, Object> args, HandleRegistry registry) {
        String shellHandle = stringArg(args, "shellHandle", true);
        Optional<SessionChannelNG> shell = registry.shell(shellHandle);
        if (shell.isEmpty()) {
            return error("Unknown or closed shellHandle: " + shellHandle);
        }

        try {
            ExpectShell.ExpectShellBuilder builder = ExpectShell.ExpectShellBuilder.create().withSession(shell.get());
            int startupTimeoutSeconds = intArg(args, "startupTimeoutSeconds", 30);
            builder.withStartupTimeoutSec(Math.max(1, startupTimeoutSeconds));

            if (!boolArg(args, "detectSettings", true)) {
                builder.withoutDetectSettings();
            }

            String osValue = stringArg(args, "os", false);
            if (osValue != null && !osValue.isBlank()) {
                Optional<ExpectShell.OS> os = parseExpectShellOs(osValue);
                if (os.isEmpty()) {
                    return error("Invalid os value for expect_open: " + osValue);
                }
                builder.withOS(os.get());
            }

            String encoding = stringArg(args, "encoding", false);
            if (encoding != null && !encoding.isBlank()) {
                builder.withEncoding(encoding);
            }

            String passwordPrompt = stringArg(args, "passwordPrompt", false);
            if (passwordPrompt != null) {
                builder.withPasswordPrompt(passwordPrompt);
            }

            String passwordErrorText = stringArg(args, "passwordErrorText", false);
            if (passwordErrorText != null) {
                builder.withPasswordErrorText(passwordErrorText);
            }

            ExpectShell expectShell = builder.build();
            String expectShellHandle = registry.registerExpectShell(expectShell, shellHandle);
            return ok(Map.of(
                    "expectShellHandle", expectShellHandle,
                    "shellHandle", shellHandle,
                    "osType", expectShell.getOsType(),
                    "osDescription", expectShell.getOsDescription()));
        }
        catch (ShellTimeoutException e) {
            return error("expect_open timed out during startup: " + e.getMessage());
        }
        catch (Exception e) {
            return error("expect_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellGetCharacterEncoding(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of(
                "expectShellHandle", expectShellHandle,
                "characterEncoding", expectShell.get().getCharacterEncoding()));
    }

    private static McpSchema.CallToolResult expectShellSetCharacterEncoding(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        String characterEncoding = stringArg(args, "characterEncoding", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        try {
            expectShell.get().setCharacterEncoding(characterEncoding);
            return ok(Map.of(
                    "expectShellHandle", expectShellHandle,
                    "characterEncoding", expectShell.get().getCharacterEncoding()));
        }
        catch (Exception e) {
            return error("expect_set_character_encoding failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellSetShellInitTimeout(Map<String, Object> args) {
        int timeoutMs = intArg(args, "timeoutMs", -1);
        if (timeoutMs < 0) {
            return error("expect_set_shell_init_timeout requires timeoutMs >= 0");
        }
        return error("The legacy process-global ExpectShell init timeout is disabled. "
                + "Use startupTimeoutSeconds on expect_open for each shell.");
    }

    private static McpSchema.CallToolResult expectShellInStartup(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "inStartup", expectShell.get().inStartup()));
    }

    private static McpSchema.CallToolResult expectShellSu(Map<String, Object> args, HandleRegistry registry,
            SshAuthenticationBroker broker, String owner) {
        return startElevation(args, registry, broker, owner, true);
    }

    private static McpSchema.CallToolResult expectShellSudo(Map<String, Object> args, HandleRegistry registry,
            SshAuthenticationBroker broker, String owner) {
        return startElevation(args, registry, broker, owner, false);
    }

    private static McpSchema.CallToolResult startElevation(Map<String, Object> args, HandleRegistry registry,
            SshAuthenticationBroker broker, String owner, boolean nested) {
        if (!(nested ? Set.of("expectShellHandle", "targetUser") : Set.of("expectShellHandle", "targetUser", "cmd"))
                .containsAll(args.keySet())) return error("Unsupported elevation argument.");
        String handle = stringArg(args, "expectShellHandle", true);
        String target = defaultString(stringArg(args, "targetUser", nested), "root");
        String command = nested ? "" : stringArg(args, "cmd", true);
        if (!target.matches("[a-zA-Z_][a-zA-Z0-9_.-]{0,63}") || (!nested && (command.isBlank()
                || command.length() > 4096 || command.chars().anyMatch(Character::isISOControl)))) {
            return error("Invalid command or target user.");
        }
        var shell = registry.expectShell(handle).orElse(null);
        var context = registry.executionContext(args).orElse(null);
        String terminal = registry.terminalHandle(args);
        if (shell == null || terminal == null || context == null
                || context.sshHandle() == null || context.identity() == null) {
            return error("A verified SSH expect shell is required.");
        }
        var ssh = registry.ssh(context.sshHandle()).orElse(null);
        if (ssh == null) return error("A verified SSH expect shell is required.");
        try {
            String fingerprint = ssh.getConnection().getHostKey().getFingerprint();
            Runnable release = registry.reserveElevation(terminal);
            var closeOnAbort = new java.util.concurrent.atomic.AtomicBoolean(true);
            SshAuthenticationBroker.Request request;
            try {
                request = broker.startShellWithResult(owner, ssh.getHost(), ssh.getPort(), context.identity(),
                        fingerprint, () -> {
                            try { if (closeOnAbort.get()) registry.closeShell(terminal); }
                            finally { release.run(); }
                        }, interaction -> {
                            String method = nested ? "su" : "sudo";
                            var password = new java.util.concurrent.atomic.AtomicReference<String>();
                            ExpectShell.PasswordPromptDisplay prompt = ignored -> {
                                try {
                                    String description = "Password for " + method + " as " + target;
                                    if (!nested) description += ". Command: " + command;
                                    String answer = interaction.request(method, List.of(description)).getFirst();
                                    if (answer.isEmpty() || answer.chars().anyMatch(Character::isISOControl)) {
                                        throw new IllegalArgumentException("Invalid elevation response");
                                    }
                                    password.set(answer);
                                    return answer;
                                } catch (Exception failure) {
                                    throw new IllegalStateException("Elevation response unavailable");
                                }
                            };
                            var matcher = new com.sshtools.client.shell.ShellDefaultMatcher();
                            if (nested) {
                                var child = shell.su("su - " + target, prompt, matcher);
                                return ignored -> registry.inSession(owner, () -> {
                                    String childHandle = registry.registerChildExpectShell(child, handle, "su " + target);
                                    release.run();
                                    return Map.of("expectShellHandle", handle, "childExpectShellHandle", childHandle,
                                            "targetUser", target);
                                });
                            }
                            String marker = "maverick-sudo-" + java.util.UUID.randomUUID() + ":";
                            // Keep the marker out of the echoed command and run sudo in the existing terminal.
                            String quotedPrompt = shellQuote(marker.substring(0, 14)) + shellQuote(marker.substring(14));
                            var process = shell.sudo("sudo -p " + quotedPrompt + " -u " + target
                                    + " -- sh -c " + shellQuote(command), prompt, marker, matcher);
                            process.waitFor();
                            var result = shellProcessPayload(handle, process);
                            String output = result.get("output").toString().replace(marker, "");
                            String used = password.getAndSet(null);
                            if (used != null) output = output.replace(used, "[redacted]");
                            result.put("output", output);
                            closeOnAbort.set(false);
                            release.run();
                            return ignored -> result;
                        });
            } catch (RuntimeException failure) {
                release.run();
                throw failure;
            }
            var initial = request.initial();
            return ok("authenticated".equals(initial.get("status")) ? request.complete(registry) : initial);
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            return error("Elevation request interrupted.");
        } catch (Exception failure) {
            return error("Could not start elevation on this expect shell.");
        }
    }

    private static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static McpSchema.CallToolResult expectShellIsClosed(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "closed", expectShell.get().isClosed()));
    }

    private static McpSchema.CallToolResult expectShellExit(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }

        try {
            expectShell.get().exit();
            if (registry.nestedExpectShell(expectShellHandle)) registry.forgetNestedExpectShell(expectShellHandle);
            else registry.closeExpectShell(expectShellHandle);
            return ok(Map.of("expectShellHandle", expectShellHandle, "closed", true));
        }
        catch (Exception e) {
            return error("expect_exit failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellGetNewline(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "newline", expectShell.get().getNewline()));
    }

    private static McpSchema.CallToolResult expectShellExecuteWithOutput(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        String cmd = stringArg(args, "cmd", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }

        try {
            return ok(Map.of(
                    "expectShellHandle", expectShellHandle,
                    "cmd", cmd,
                    "output", expectShell.get().executeWithOutput(cmd)));
        }
        catch (Exception e) {
            return error("expect_execute_with_output failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellExecuteWithExitCode(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        String cmd = stringArg(args, "cmd", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }

        try {
            return ok(Map.of(
                    "expectShellHandle", expectShellHandle,
                    "cmd", cmd,
                    "exitCode", expectShell.get().executeWithExitCode(cmd)));
        }
        catch (Exception e) {
            return error("expect_execute_with_exit_code failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellExecute(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        String cmd = stringArg(args, "cmd", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }

        try {
            expectShell.get().execute(cmd);
            return ok(Map.of("expectShellHandle", expectShellHandle, "cmd", cmd, "executed", true));
        }
        catch (Exception e) {
            return error("expect_execute failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellExecuteCommand(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        String cmd = stringArg(args, "cmd", true);
        boolean matchPromptMarker = boolArg(args, "matchPromptMarker", false);
        boolean consume = boolArg(args, "consume", true);
        String charset = stringArg(args, "charset", false);
        if (!consume) {
            return error("expect_execute_command requires consume=true; asynchronous ShellProcess handles are not retained.");
        }

        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown or closed expectShellHandle: " + expectShellHandle);
        }
        try {
            ShellProcess process = charset == null
                    ? expectShell.get().executeCommand(cmd, matchPromptMarker, consume)
                    : expectShell.get().executeCommand(cmd, matchPromptMarker, consume, charset);
            return ok(shellProcessPayload(expectShellHandle, process));
        }
        catch (Exception e) {
            return error("expect_execute_command failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult expectShellGetNumCommandsExecuted(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "numCommandsExecuted", expectShell.get().getNumCommandsExecuted()));
    }

    private static McpSchema.CallToolResult expectShellGetOsType(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "osType", expectShell.get().getOsType()));
    }

   private static McpSchema.CallToolResult expectShellGetOsDescription(Map<String, Object> args, HandleRegistry registry) {
        String expectShellHandle = stringArg(args, "expectShellHandle", true);
        Optional<ExpectShell> expectShell = registry.expectShell(expectShellHandle);
        if (expectShell.isEmpty()) {
            return error("Unknown expectShellHandle: " + expectShellHandle);
        }
        return ok(Map.of("expectShellHandle", expectShellHandle, "osDescription", expectShell.get().getOsDescription()));
    }

    private static McpSchema.CallToolResult sftpOpen(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        String remotePath = defaultString(stringArg(args, "remotePath", false), "/");
        try {
            SftpClient sftp = SftpClient.SftpClientBuilder.create()
                    .withClient(ssh.get())
                    .withRemotePath(remotePath)
                    .build();
            String handle = registry.registerSftp(sftp);
            return ok(Map.of("sftpHandle", handle, "sshHandle", sshHandle, "remotePath", remotePath));
        }
        catch (Exception e) {
            return error("sftp_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpPwd(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            return ok(Map.of("sftpHandle", sftpHandle, "pwd", sftp.get().pwd()));
        }
        catch (Exception e) {
            return error("sftp_pwd failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpCd(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            sftp.get().cd(path);
            return ok(Map.of("sftpHandle", sftpHandle, "pwd", sftp.get().pwd()));
        }
        catch (Exception e) {
            return error("sftp_cd failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpLs(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", false);
        String filter = stringArg(args, "filter", false);
        boolean regexFilter = boolArg(args, "regexFilter", false);
        int maximumFiles = intArg(args, "maximumFiles", 0);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            SftpFile[] files;
            if (filter == null || filter.isBlank()) {
                files = path == null ? sftp.get().ls() : sftp.get().ls(path);
            }
            else {
                files = sftp.get().ls(path == null ? "." : path, filter, regexFilter, maximumFiles);
            }

            List<Map<String, Object>> entries = new ArrayList<>();
            if (files != null) {
                for (SftpFile file : files) {
                    entries.add(sftpFileToMap(file));
                }
            }
            return ok(Map.of("sftpHandle", sftpHandle, "path", path == null ? "." : path, "entries", entries));
        }
        catch (Exception e) {
            return error("sftp_ls failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpStat(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        boolean followLink = boolArg(args, "followLink", true);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            SftpFileAttributes attrs = followLink ? sftp.get().stat(path) : sftp.get().statLink(path);
            return ok(Map.of("sftpHandle", sftpHandle, "path", path, "attributes", sftpAttributesToMap(attrs)));
        }
        catch (Exception e) {
            return error("sftp_stat failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpMkdir(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        boolean parents = boolArg(args, "parents", false);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            if (parents) {
                sftp.get().mkdirs(path);
            }
            else {
                sftp.get().mkdir(path);
            }
            return ok(Map.of("sftpHandle", sftpHandle, "path", path, "parents", parents));
        }
        catch (Exception e) {
            return error("sftp_mkdir failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpRmdir(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            sftp.get().rmdir(path);
            return ok(Map.of("sftpHandle", sftpHandle, "path", path));
        }
        catch (Exception e) {
            return error("sftp_rmdir failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpRm(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        boolean recursive = boolArg(args, "recursive", false);
        boolean force = boolArg(args, "force", false);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            sftp.get().rm(path, force, recursive);
            return ok(Map.of("sftpHandle", sftpHandle, "path", path, "recursive", recursive, "force", force));
        }
        catch (Exception e) {
            return error("sftp_rm failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpRename(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String oldPath = stringArg(args, "oldPath", true);
        String newPath = stringArg(args, "newPath", true);
        boolean posix = boolArg(args, "posix", false);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            sftp.get().rename(oldPath, newPath, posix);
            return ok(Map.of("sftpHandle", sftpHandle, "oldPath", oldPath, "newPath", newPath));
        }
        catch (Exception e) {
            return error("sftp_rename failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpSymlink(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String target = stringArg(args, "target", true);
        String linkPath = stringArg(args, "linkPath", true);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            sftp.get().symlink(target, linkPath);
            return ok(Map.of("sftpHandle", sftpHandle, "target", target, "linkPath", linkPath));
        }
        catch (Exception e) {
            return error("sftp_symlink failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpChmod(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        String permissions = stringArg(args, "permissions", true);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            PosixPermissions perms = PosixPermissionsBuilder.create().fromFileModeString(permissions).build();
            sftp.get().chmod(perms, path);
            return ok(Map.of("sftpHandle", sftpHandle, "path", path, "permissions", permissions));
        }
        catch (Exception e) {
            return error("sftp_chmod failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpChown(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        String owner = stringArg(args, "owner", false);
        String group = stringArg(args, "group", false);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            if (owner != null && group != null) {
                sftp.get().chown(owner, group, path);
            }
            else if (owner != null) {
                sftp.get().chown(owner, path);
            }
            else {
                return error("sftp_chown requires owner or both owner and group");
            }
            return ok(Map.of("sftpHandle", sftpHandle, "path", path, "owner", owner, "group", group));
        }
        catch (Exception e) {
            return error("sftp_chown failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpFileOpen(Map<String, Object> args, HandleRegistry registry) {
        String sftpHandle = stringArg(args, "sftpHandle", true);
        String path = stringArg(args, "path", true);
        boolean read = boolArg(args, "read", true);
        boolean write = boolArg(args, "write", false);
        boolean create = boolArg(args, "create", false);
        boolean truncate = boolArg(args, "truncate", false);
        boolean append = boolArg(args, "append", false);

        Optional<SftpClient> sftp = registry.sftp(sftpHandle);
        if (sftp.isEmpty()) {
            return error("Unknown sftpHandle: " + sftpHandle);
        }
        try {
            int flags = 0;
            if (read) flags |= SftpChannel.OPEN_READ;
            if (write) flags |= SftpChannel.OPEN_WRITE;
            if (create) flags |= SftpChannel.OPEN_CREATE;
            if (truncate) flags |= SftpChannel.OPEN_TRUNCATE;
            if (append) flags |= SftpChannel.OPEN_APPEND;
            if (flags == 0) {
                return error("sftp_file_open requires at least one of read/write/create/truncate/append");
            }

            SftpHandle fileHandle = sftp.get().openFile(path, flags);
            String fileHandleId = registry.registerSftpFile(fileHandle);
            return ok(Map.of(
                    "sftpFileHandle", fileHandleId,
                    "sftpHandle", sftpHandle,
                    "path", path,
                    "flags", flags));
        }
        catch (Exception e) {
            return error("sftp_file_open failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpFileRead(Map<String, Object> args, HandleRegistry registry) {
        String fileHandleId = stringArg(args, "sftpFileHandle", true);
        long offset = longArg(args, "offset", 0);
        int length = intArg(args, "length", 8192);
        boolean base64 = boolArg(args, "base64", false);

        Optional<SftpHandle> handle = registry.sftpFile(fileHandleId);
        if (handle.isEmpty()) {
            return error("Unknown sftpFileHandle: " + fileHandleId);
        }
        try {
            byte[] buffer = new byte[length];
            int read = handle.get().read(offset, buffer, 0, length);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("sftpFileHandle", fileHandleId);
            payload.put("offset", offset);
            payload.put("bytesRead", read);

            if (read > 0) {
                byte[] data = read == length ? buffer : java.util.Arrays.copyOf(buffer, read);
                if (base64) {
                    payload.put("data", Base64.getEncoder().encodeToString(data));
                    payload.put("encoding", "base64");
                }
                else {
                    payload.put("data", new String(data, StandardCharsets.UTF_8));
                    payload.put("encoding", "utf-8");
                }
            }
            else {
                payload.put("data", "");
                payload.put("encoding", "utf-8");
            }
            return ok(payload);
        }
        catch (Exception e) {
            return error("sftp_file_read failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult sftpFileWrite(Map<String, Object> args, HandleRegistry registry) {
        String fileHandleId = stringArg(args, "sftpFileHandle", true);
        long offset = longArg(args, "offset", 0);
        String data = stringArg(args, "data", true);
        boolean base64 = boolArg(args, "base64", true);

        Optional<SftpHandle> handle = registry.sftpFile(fileHandleId);
        if (handle.isEmpty()) {
            return error("Unknown sftpFileHandle: " + fileHandleId);
        }
        try {
            byte[] bytes = base64 ? Base64.getDecoder().decode(data) : data.getBytes(StandardCharsets.UTF_8);
            handle.get().write(offset, bytes, 0, bytes.length);
            return ok(Map.of(
                    "sftpFileHandle", fileHandleId,
                    "offset", offset,
                    "bytesWritten", bytes.length));
        }
        catch (Exception e) {
            return error("sftp_file_write failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult tunnelOpenLocal(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        String protocol = defaultString(stringArg(args, "protocol", false), "tcp");
        
        try {
            ForwardingRequestBuilder builder = ForwardingRequestBuilder.create();

            if ("unix".equalsIgnoreCase(protocol)) {
                builder.withProtocol(Protocol.DOMAIN_SOCKETS)
                        .withBindPath(stringArg(args, "bindPath", true))
                        .withDestinationPath(stringArg(args, "destinationPath", true));
            }
            else {
                builder.withProtocol(Protocol.TCP)
                        .withBind(defaultString(stringArg(args, "bindAddress", false), "::"), intArg(args, "bindPort", 0))
                        .withDestination(stringArg(args, "destinationAddress", true), intArg(args, "destinationPort", 0));
            }

            ForwardingHandle tunnel = ssh.get().bindLocal(builder.build());
            String tunnelHandle = registry.registerTunnel(tunnel);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("tunnelHandle", tunnelHandle);
            payload.put("type", "local");
            payload.put("boundPort", tunnel.boundPort().orElse(null));
            payload.put("boundPath", tunnel.boundPath().orElse(null));
            return ok(payload);
        }
        catch (UnauthorizedException | SshException e) {
        	e.printStackTrace();
            return error("tunnel_open_local failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult tunnelOpenRemote(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        String protocol = defaultString(stringArg(args, "protocol", false), "tcp");

        try {
            ForwardingRequestBuilder builder = ForwardingRequestBuilder.create();

            if ("unix".equalsIgnoreCase(protocol)) {
                builder.withProtocol(Protocol.DOMAIN_SOCKETS)
                        .withBindPath(stringArg(args, "bindPath", true))
                        .withDestinationPath(stringArg(args, "destinationPath", true));
            }
            else {
                builder.withProtocol(Protocol.TCP)
                        .withBind(defaultString(stringArg(args, "bindAddress", false), "127.0.0.1"), intArg(args, "bindPort", 0))
                        .withDestination(stringArg(args, "destinationAddress", true), intArg(args, "destinationPort", 0));
            }

            ForwardingHandle tunnel = ssh.get().bindRemote(builder.build());
            String tunnelHandle = registry.registerTunnel(tunnel);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("tunnelHandle", tunnelHandle);
            payload.put("type", "remote");
            payload.put("boundPort", tunnel.boundPort().orElse(null));
            payload.put("boundPath", tunnel.boundPath().orElse(null));
            return ok(payload);
        }
        catch (UnauthorizedException | SshException e) {
        	e.printStackTrace();
            return error("tunnel_open_remote failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult scpCopyTo(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        String localPath = stringArg(args, "localPath", true);
        String remotePath = stringArg(args, "remotePath", true);
        boolean recursive = boolArg(args, "recursive", false);

        try {
            ScpClient scp = new ScpClient(ssh.get());
            scp.put(localPath, remotePath, recursive);

            return ok(Map.of("direction", "upload", "localPath", localPath, "remotePath", remotePath));
        }
        catch (Exception e) {
            return error("scp_copy_to failed: " + e.getMessage());
        }
    }

    private static void applySocketOptions(Socket socket, Map<String, Object> options) throws SocketException {
        if (options.containsKey("tcpNoDelay")) {
            socket.setTcpNoDelay(boolArg(options, "tcpNoDelay", false));
        }
        if (options.containsKey("keepAlive")) {
            socket.setKeepAlive(boolArg(options, "keepAlive", false));
        }
        if (options.containsKey("reuseAddress")) {
            socket.setReuseAddress(boolArg(options, "reuseAddress", false));
        }
        if (options.containsKey("oobInline")) {
            socket.setOOBInline(boolArg(options, "oobInline", false));
        }
        if (options.containsKey("sendBufferSize")) {
            socket.setSendBufferSize(intArg(options, "sendBufferSize", 0));
        }
        if (options.containsKey("receiveBufferSize")) {
            socket.setReceiveBufferSize(intArg(options, "receiveBufferSize", 0));
        }
        if (options.containsKey("soTimeoutMs")) {
            socket.setSoTimeout(intArg(options, "soTimeoutMs", 0));
        }
        if (options.containsKey("lingerSeconds")) {
            int lingerSeconds = intArg(options, "lingerSeconds", -1);
            if (lingerSeconds < 0) {
                socket.setSoLinger(false, 0);
            }
            else {
                socket.setSoLinger(true, lingerSeconds);
            }
        }
        if (options.containsKey("trafficClass")) {
            socket.setTrafficClass(intArg(options, "trafficClass", 0));
        }
    }

    private static void applyServerSocketOptions(ServerSocket listener, Map<String, Object> options) throws SocketException {
        if (options.containsKey("reuseAddress")) {
            listener.setReuseAddress(boolArg(options, "reuseAddress", false));
        }
        if (options.containsKey("receiveBufferSize")) {
            listener.setReceiveBufferSize(intArg(options, "receiveBufferSize", 0));
        }
        if (options.containsKey("soTimeoutMs")) {
            listener.setSoTimeout(intArg(options, "soTimeoutMs", 0));
        }
    }

    private static McpSchema.CallToolResult scpCopyFrom(Map<String, Object> args, HandleRegistry registry) {
        String sshHandle = stringArg(args, "sshHandle", true);
        Optional<SshClient> ssh = registry.ssh(sshHandle);
        if (ssh.isEmpty()) {
            return error("Unknown sshHandle: " + sshHandle);
        }

        String remotePath = stringArg(args, "remotePath", true);
        String localPath = stringArg(args, "localPath", true);
        boolean recursive = boolArg(args, "recursive", false);

        try {
            ScpClient scp = new ScpClient(ssh.get());
            scp.get(localPath, remotePath, recursive);

            return ok(Map.of("direction", "download", "localPath", localPath, "remotePath", remotePath));
        }
        catch (Exception e) {
            return error("scp_copy_from failed: " + e.getMessage());
        }
    }

    private static McpSchema.CallToolResult runGated(ToolGate toolGate, HandleRegistry registry,
            String owner, McpSchema.CallToolRequest request, ToolExecutor executor) {
        // Immutable snapshot: the gate assesses exactly what the executor receives.
        Map<String, Object> args = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(toolArgs(request)));
        String toolName = request.name();
        if (toolName.equals("ssh_connect") && !Set.of("host", "port", "username", "connectTimeoutMs",
                "idleConnectionTimeoutSeconds", "confirm").containsAll(args.keySet())) {
            return error("Unsupported SSH connection argument. Use the configured authentication interaction provider.");
        }
        if (args.keySet().stream().anyMatch(key -> key.toLowerCase(java.util.Locale.ROOT).contains("password")
                || key.toLowerCase(java.util.Locale.ROOT).contains("passphrase"))) {
            return error("Credentials are only accepted through the configured authentication interaction provider.");
        }
        if (!registry.handlesBelongTo(args, owner)) return error("Handle is unavailable to this MCP session.");
        Optional<StandardGatedTool> gatedTool = StandardGatedTool.fromToolName(toolName);
        if (gatedTool.isEmpty()) {
            return error("Unknown gated tool: " + toolName);
        }

        try {
            if (toolGate.enforcesCommandBoundary()) {
                Optional<String> violation = CommandBoundary.check(toolName, args, registry);
                if (violation.isPresent()) {
                    return error(violation.get());
                }
            }
            Optional<String> verificationMessage = toolGate.verify(gatedTool.get(), args,
                    registry.executionContext(args));
            if (verificationMessage.isPresent()) {
                return confirmationRequired(verificationMessage.get(), gatedTool.get(), args);
            }
            java.time.Instant startedAt = java.time.Instant.now();
            McpSchema.CallToolResult result = null;
            try {
                result = registry.terminalHandle(args) == null
                        ? registry.inSession(owner, () -> executor.execute(args))
                        : registry.useTerminal(args, () -> registry.inSession(owner, () -> executor.execute(args)),
                                () -> error("The terminal is busy or a nested shell is active."));
                return result;
            }
            finally {
                try {
                    toolGate.completed(gatedTool.get(), args, result, startedAt, java.time.Instant.now());
                }
                catch (RuntimeException ignored) {
                    // Outcome reporting must never alter the tool result.
                }
            }
        }
        catch (ToolPermissionDenied e) {
            return error(defaultString(e.getMessage(), "Permission denied for tool: " + toolName));
        }
    }

    private static McpSchema.CallToolResult confirmationRequired(String message, StandardGatedTool tool, Map<String, Object> args) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("approved", false);
        payload.put("policy", "prompt");
        payload.put("message", message);
        payload.put("tool", tool.toolName());
        payload.put("arguments", safeConfirmationArguments(args));
        payload.put("next", "Call again with confirm=true to continue.");
        return ok(payload);
    }

    private static Map<String, Object> safeConfirmationArguments(Map<String, Object> args) {
        Map<String, Object> sanitized = new LinkedHashMap<>(args);
        sanitized.remove("password");
        sanitized.remove("privateKeyPassphrase");
        return sanitized;
    }

    private static McpSchema.CallToolResult closeResult(String type, boolean closed) {
        if (!closed) {
            return error(type + " handle not found or close failed");
        }
        return ok(Map.of("closed", true, "type", type));
    }

    private static byte[] readAvailable(InputStream input, int maxBytes) throws IOException {
        int available = input.available();
        if (available <= 0) {
            return new byte[0];
        }
        int size = Math.min(Math.max(1, maxBytes), available);
        
        // WORKS
        byte[] bytes = new byte[size];
        int read = input.read(bytes);
        
//        if(read != available) {
//            System.err.println("Warning: readAvailable read " + read + " bytes, but available was " + available);
//        }
        
        return read == -1 ? new byte[0] : bytes;
        
        // HANGS
//        byte[] bytes = input.readNBytes(size);
//        return bytes == null ? new byte[0] : bytes;
    }

    private static Map<String, Object> sftpFileToMap(SftpFile file) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("filename", file.getFilename());
        map.put("absolutePath", file.getAbsolutePath());
        map.put("longName", file.getLongname());
        map.put("attributes", sftpAttributesToMap(file.attributes()));
        return map;
    }

    private static Optional<ExpectShell.OS> parseExpectShellOs(String value) {
        try {
            return Optional.of(ExpectShell.OS.valueOf(value.trim().toUpperCase()));
        }
        catch (Exception e) {
            return Optional.empty();
        }
    }

    private static Map<String, Object> shellProcessPayload(String expectShellHandle, ShellProcess process) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("expectShellHandle", expectShellHandle);
        payload.put("active", process.isActive());
        payload.put("exitCode", process.getExitCode());
        payload.put("succeeded", process.hasSucceeded());
        payload.put("output", process.getCommandOutput());
        return payload;
    }

    private static Map<String, Object> sftpAttributesToMap(SftpFileAttributes attrs) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("type", attrs.type());
        map.put("directory", attrs.isDirectory());
        map.put("file", attrs.isFile());
        map.put("link", attrs.isLink());
        if (attrs.hasSize()) {
            map.put("size", attrs.size().longValue());
        }
        if (attrs.hasPermissions()) {
            map.put("permissions", attrs.toPermissionsString());
        }
        if (attrs.hasUsername()) {
            map.put("username", attrs.username());
        }
        if (attrs.hasGroup()) {
            map.put("group", attrs.group());
        }
        if (attrs.hasUid()) {
            map.put("uid", attrs.uid());
        }
        if (attrs.hasGid()) {
            map.put("gid", attrs.gid());
        }
        if (attrs.hasLastModifiedTime()) {
            map.put("lastModifiedTime", attrs.lastModifiedTime().toMillis());
        }
        if (attrs.hasLastAccessTime()) {
            map.put("lastAccessTime", attrs.lastAccessTime().toMillis());
        }
        return map;
    }


}
