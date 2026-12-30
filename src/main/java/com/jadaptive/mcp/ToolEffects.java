package com.jadaptive.mcp;

import io.modelcontextprotocol.spec.McpSchema.ToolAnnotations;

/** Describe the maximum effect of a call across supported destination policies. */
final class ToolEffects {
    private ToolEffects() {}

    static ToolAnnotations annotations(String name) {
        return switch (name) {
            case "get_version", "sshteam_status", "cmdintelligence_status", "ssh_status", "ssh_secret_list", "ssh_operation_status",
                    "ssh_connect_complete", "shell_process_input_complete",
                    "shell_status", "shell_process_status", "socket_status", "tunnel_status",
                    "sftp_pwd" -> hints(true, false, false);
            case "sftp_ls", "sftp_stat", "sftp_file_read" -> hints(true, false, true);
            case "ssh_operation_cancel", "ssh_close", "shell_close", "shell_process_cancel",
                    "socket_close", "socket_listen_close", "tunnel_close", "sftp_close",
                    "sftp_file_close", "ssh_secret_delete" -> hints(false, true, false);
            case "secure_relay_form", "ssh_connect", "shell_open", "sftp_open", "sftp_cd", "sftp_mkdir",
                    "sftp_symlink", "socket_open", "socket_listen_open", "socket_listen_accept",
                    "tunnel_open_local", "tunnel_open_remote", "sshteam_register",
                    "sshteam_register_poll", "cmdintelligence_register", "cmdintelligence_register_poll" -> hints(false, false, true);
            // Reads drain the process buffer. They cannot be replayed.
            case "shell_process_read" -> hints(false, false, false);
            case "socket_read", "socket_set_options" -> hints(false, false, true);
            case "ssh_exec", "shell_exec", "shell_execute_and_output",
                    "shell_exec_with_password_prompt", "shell_open_child", "shell_process_write", "shell_process_request_input",
                    "shell_process_inject_secret", "ssh_secret_create",
                    "sftp_rmdir", "sftp_rm", "sftp_rename", "sftp_chmod", "sftp_chown",
                    "sftp_file_open", "sftp_file_write", "sshteam_revoke_device", "cmdintelligence_deregister",
                    "socket_write", "scp_copy_to", "scp_copy_from" -> hints(false, true, true);
            default -> null; // Extensions own their annotations.
        };
    }

    private static ToolAnnotations hints(boolean readOnly, boolean destructive, boolean openWorld) {
        return ToolAnnotations.builder().readOnlyHint(readOnly).destructiveHint(destructive)
                .openWorldHint(openWorld).build();
    }
}
