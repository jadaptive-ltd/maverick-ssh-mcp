# Maverick SSH MCP operational reference

This reference contains operational detail omitted from the discovery-focused [README](../README.md).

## SSH authentication

Ask the client to connect with a host, port, and SSH username. The server uses the SSH configuration and credentials available to the operating-system account running Maverick:

| Method | Behaviour | Human action |
| --- | --- | --- |
| SSH Teams | Uses a certificate from an enrolled device when the deployment is configured | Complete device registration in a browser |
| SSH agent | Asks an accessible agent to sign with an eligible key | Load and unlock the key before connecting |
| Local private key | Uses eligible keys from SSH configuration or standard identity filenames | Enter an encrypted key's passphrase in the local auth flow |
| SSH password | Uses an eligible credential retained for the verified destination and account | Enter the password in the local auth flow |
| Keyboard-interactive | Relays labelled server challenges to the interaction provider | Answer prompts locally; responses can include one-time codes |

The default order is `teams,agent,publickey,password,keyboard-interactive`. Set `MAVERICK_SSH_AUTH_METHODS` to an ordered comma-separated subset. Supported SSH configuration includes `Host`, `IdentityFile`, `IdentitiesOnly`, `PreferredAuthentications`, and method enablement settings.

### Host-key verification

Maverick checks `~/.ssh/known_hosts` in the server process user's environment. A new or changed key pauses authentication and presents the destination, algorithm, fingerprint, and any previous fingerprint. Verify the fingerprint independently, then trust and save a new key or replace the changed entry. Revoked keys and unsafe known-hosts replacements cannot be approved.

### Respond to local requests

Desktop stdio on macOS, Windows, or a Linux desktop can use a browser listener bound to `127.0.0.1` on an operating-system-selected port. Each link is specific to one request. Browser authentication is not enabled in containers or SSH-launched/CI sessions. Set `MAVERICK_AUTH_LOCAL_BROWSER=false` to force terminal handling or `true` to request it explicitly where browser display is available.

The terminal companion works under the same operating-system account and home directory:

```bash
maverick-auth instances
maverick-auth requests
maverick-auth respond REQUEST_ID
maverick-auth cancel REQUEST_ID
maverick-auth credentials list
maverick-auth credentials remove CREDENTIAL_ID
```

For standalone Java or native execution use `maverick-ssh-mcp auth`; packaged DEB/RPM, macOS, Windows, and MCPB companion commands are listed in the [README](../README.md). For Docker, run `maverick-auth` with `docker exec` inside the container. The management channel is loopback-only and does not publish another container port.

Requests expire after 300 seconds by default. Set `MAVERICK_AUTH_TIMEOUT_SECONDS` to change that lifetime.

The status API preserves its existing terminal states. `failed`, `cancelled`, and
`expired` responses also include `failureReason`, using one of
`connection_failed`, `connection_timeout`, `authentication_failed`, `rejected`,
`cancelled`, `expired`, or `failed`. A log entry is emitted once when a request
reaches a failed terminal state. Its `trace` is the first 16 lowercase hex
characters of SHA-256 over the UTF-8 request ID; raw IDs, links, payloads,
exception data, and secrets are never logged.

`Use once` is the default for a password or key passphrase. Session retention lasts until the server exits. Optional secure saves depend on a working Jadaptive HSM provider.

| Provider | Configuration |
| --- | --- |
| `keychain`, `dpapi`, `secret-service` | macOS Keychain, Windows DPAPI, or Linux Secret Service |
| `software` | PKCS#12 store, defaulting below the persistent state directory |
| `pkcs11` | SunPKCS11 configuration plus an accessible token |
| `windows`, `mac`, `secure-enclave`, `jca`, `gcp-kms` | Corresponding OS, Java, or cloud provider configuration |

Automatic provider selection is `auto`. Set `MAVERICK_AUTH_HSM_PROVIDER=disabled` to disable secure saves. An explicitly configured provider that cannot initialise prevents startup. Secure saved records are metadata-listable and removable with `maverick-auth`; do not copy the encrypted vault between unrelated provider keys or operating-system identities.

For the software provider, set `MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD` through deployment secrets. A container volume at `/root/.maverick-ssh-mcp` retains records and the default keystore. The keystore password remains separate from the volume and must be supplied consistently after replacement.

## Persistent state

The default product state directory is:

```text
~/.maverick-ssh-mcp
```

Set `MAVERICK_MCP_STATE_DIR` or pass `--state-dir PATH` to select another root. OAuth and managed-access components retain their specific `MCP_OAUTH_STATE_DIR` and `MCP_ACCESS_STATE_DIR` overrides.

Maverick migrates legacy `~/.sshteam-mcp` state into an empty default destination. It uses a directory move when possible. If a mount prevents that move, it copies the state and retains the source as a backup. If both directories have independent state, the error lists both paths. Select the authoritative root with `MAVERICK_MCP_STATE_DIR` or `--state-dir`.

In Docker, stop the old container and attach its **same named volume** at `/root/.maverick-ssh-mcp` when replacing it. If both mount paths are present for migration, use an empty **named** volume at the new path so subsequent changes survive replacement. Review any component-specific paths that still point into the old mount.

Local authentication discovery and IPC state live separately at `~/.maverick-ssh-mcp-runtime/auth`. This runtime state is not part of the persistent product volume.

## Command, file, and tunnel policy

The standard launcher defaults to `--command-policy-mode open`. The ordinary tool gate asks for explicit confirmation on direct delete operations unless `--destructive-policy allow` is selected. It does not make arbitrary shell commands read-only and does not cover an equivalent deletion performed through a shell.

- `open`: ordinary per-tool gate.
- `interactive`: request browser/terminal approval for unmatched commands, SFTP reads, or tunnels.
- `strict`: require a matching rule before an operation; missing or invalid policy prevents startup.

The default policy is `command-policy.ini` in the persistent state directory. Override it with `--command-policy PATH`.

```ini
[default]
allow = uptime
allow = systemctl status *

[deploy@prod.example]
allow = systemctl restart (nginx|apache|mysql)
filesystem = yes
allow_sftp_path = /home/deploy/*
tunnel = destination.local:2232
tunnel = destination.remote:*

[lee@other.example:2222]
inherit-default = false
allow = systemctl status postgresql
filesystem = no
```

A destination section identifies `username`, host, and optional port. Command rules apply to both `ssh_exec` and persistent-shell command starts. Tokens are whitespace-delimited: `*` means one argument and a final `**` covers remaining arguments. Parentheses with pipes select one token alternative. Shell operators, quoting, substitutions, and raw process writes are blocked while command mediation is active. Even an allowed executable keeps the remote account's full authority.

With `filesystem = yes`, SFTP is read-only and, without path rules, all paths readable by the account are allowed. Path rules may grant additional reads. A policy-managed SFTP session starts at an allowed path when root is outside policy. Canonical remote paths are checked before a resource is opened or listed, while an already-open file handle remains usable under the grant it received.

Tunnel rules permit a named TCP destination and a port or `*`. Policy-managed listeners bind to loopback. Reverse tunnels, Unix sockets, SFTP writes, SCP, and raw local I/O are unavailable in policy modes. Interactive approvals can create exact or broadened rules only in the policy file.

## Persistent shells

Open a terminal with `shell_open` and an SSH handle. Start a command with `shell_exec`, then poll `shell_process_read` until `outputDrained` is true. Completed output remains readable for five minutes. If the read buffer exceeds 65,536 characters, oldest output is discarded and `outputTruncated` is reported.

Use `shell_execute_and_output` when no input is expected. It returns output and exit code, or a process handle if the timeout is reached. Use `shell_process_status` without consuming output and `shell_process_cancel` to interrupt a process. `shell_close` closes the terminal or returns to a parent shell.

Use `shell_exec_with_password_prompt` or `shell_open_child` for a complete command expected to display an authentication prompt, such as a sudo command or identity change. Do not pass the password as a tool argument; complete the challenge through the browser or `maverick-auth`.

## HTTP modes

### Managed access

HTTP mode uses managed access when `MCP_TOKEN` is unset. `--managed-access` forces it even if `MCP_TOKEN` exists.

```bash
maverick-ssh-mcp access add_account \
  --alias development \
  --host dev.example.com \
  --username deploy \
  --password

maverick-ssh-mcp access create_token \
  --name Desktop \
  --grant deploy@development

maverick-ssh-mcp --mode http --host 127.0.0.1 --port 7693 --ssh-destination-policy=strict
```

Use the printed token as the MCP bearer credential. In Strict and Localhost modes, `ssh_connect` uses a configured alias as `host` and an approved username. In Open mode, the client supplies the actual host and account. Repeat `--grant` to permit more `username@alias` pairs. Tokens expire after 90 days by default; set `--days` when creating one. Rotate or revoke them with `access rotate_token` and `access revoke_token`.

For an SSH private key, use `--key-file PATH` and optionally `--passphrase`. Passwords and private keys are encrypted locally. `MCP_ACCESS_STATE_DIR` or a global `--access-state-dir PATH` selects the store, which defaults to `~/.maverick-ssh-mcp/access`.

### Static token and OAuth

When `MCP_TOKEN` is present, HTTP mode exposes OAuth authorization-server discovery, dynamic registration, PKCE authorization-code exchange, and bearer-token validation. OAuth-capable clients use `http://host:7693/mcp` and discover the rest automatically.

The built-in form accepts `MCP_TOKEN` as its password. Direct clients may continue to send:

```text
Authorization: Bearer <MCP_TOKEN>
```

OAuth registrations persist in the OAuth state directory. Transactions, codes, and issued OAuth access tokens remain in memory and are invalidated on restart.

For a public reverse-proxy origin, set:

```bash
MCP_OAUTH_ISSUER=https://mcp.example.com
```

The issuer is an externally visible origin, not a substitute for TLS or network access control. Do not expose the HTTP endpoint directly to the internet.

## Conditional tool registration

The standard launcher enables local authentication management before startup. That registration path intentionally excludes SCP, raw local socket tools, and the local/remote tunnel family under default open policy. An interactive or strict command policy can enable the reduced local-tunnel set. Trusted embedding runtimes that disable local auth management and provide an unrestricted connection gate can register unmanaged socket and SCP tools.

SSH Teams tools are omitted from per-token scoped managed-access servers. The per-session handle registry remains available as a resource.

## Update checks

At startup the server reads the cached available version from the product state directory and, when enabled, checks `athene.jadaptive.com`. It checks immediately if the cache is absent and otherwise schedules a daily check with up to two hours of jitter. Failure is best-effort and does not affect MCP operations.

Disable checks with either:

```bash
maverick-ssh-mcp --no-update-check
MCP_UPDATE_CHECK=false maverick-ssh-mcp
```

The CLI flag takes precedence. A cached version remains available to `get_version` while outbound checks are disabled. The request includes the installed product version and Java OS name, architecture, and version only—not SSH hosts, users, commands, credentials, Teams data, or OAuth state.

## Request diagnostics

```bash
maverick-ssh-mcp --debug-requests --mode stdio
# or:
MCP_DEBUG_REQUESTS=true maverick-ssh-mcp --mode stdio
```

Diagnostics list tool names and argument field names on stderr. They do not contain tool argument values, and stdio MCP payloads continue to use stdout.

For Java embedding extensions, OAuth providers, and development builds, see [BUILDING.md](../BUILDING.md) and the public runtime constructors in `McpRuntime`.

## Embedding HTTP extensions

A trusted Java embedding application can customize the runtime-owned root HTTP
context before startup:

```java
runtime.setHttpContextCustomizer(context ->
        context.addServlet(new ServletHolder(new StatusServlet()), "/status"));
runtime.setAdditionalBearerTokenValidator(
        token -> activeTokens.get().contains(token));
runtime.start();
```

The customizer is invoked only for HTTP mode, before the Jetty server starts. It
may attach application-owned servlets, filters, or a session handler. It must be
reserved for trusted in-process code because it has access to the root
`ServletContextHandler`; the runtime still owns the connector and server
lifecycle.

The additional bearer-token validator applies only to the configured MCP HTTP
endpoint. Its result is ORed with the existing static `MCP_TOKEN` and OAuth
access-token checks. Missing credentials, rejection, and validator exceptions
remain HTTP 401 responses. The predicate receives only the extracted bearer
token, never the HTTP request; it may read caller-owned mutable state to support
token rotation. Both extension settings must be configured before `start()` and
cannot be changed afterward.
