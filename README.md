# Maverick SSH MCP

<img src="src/main/icons/icon.png" alt="Maverick SSH MCP icon" width="88" align="right">

Give an AI client useful SSH access without putting SSH passwords, private keys, or passphrases into the AI conversation. Maverick SSH MCP exposes SSH, SFTP, SCP, tunnels, and persistent terminal sessions as MCP tools, backed by Jadaptive SSH engineering since 2002.

Use a persistent connection when an investigation needs several commands in the same shell, with retained working directory and environment. Use `ssh_exec` for a one-off stateless command; each call starts a fresh SSH exec request and does not retain shell state.

Use your existing SSH authentication methods, or use [ephemeral SSH certificates](#ephemeral-ssh-certificates) for short-lived access with centrally managed policies. Both options are available without a hosted subscription.

## Quick start

Choose **stdio** when your AI client starts the server as a local process. Choose **streamable HTTP** when you want a separately managed server, including Docker. Stdio is the simplest default for a desktop client.

### 1. Install

Install Maverick SSH MCP on its own to connect using your existing SSH authentication. If you want short-lived access, follow the [ephemeral SSH certificates](#ephemeral-ssh-certificates) setup after installing Maverick.

| Platform | Supported installer or package |
| --- | --- |
| macOS | [Apple Silicon `.pkg`](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/MACOS/aarch64/maverick-ssh-mcp.pkg) · [Intel `.pkg`](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/MACOS/amd64/maverick-ssh-mcp.pkg) |
| Windows | [Windows x64 executable](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/WINDOWS/AMD64/maverick-ssh-mcp.exe). Add its directory to PATH and run `maverick-ssh-mcp.exe auth` for terminal approvals. |
| Debian / Ubuntu | Follow the [APT repository setup](https://athene.jadaptive.com/r/debian/jadaptive/), then install `maverick-ssh-mcp` |
| Red Hat / Rocky / Alma / Fedora | Follow the [RPM repository setup](https://athene.jadaptive.com/r/rpm/jadaptive/), then install `maverick-ssh-mcp` |
| Linux standalone | [x64](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/LINUX/amd64/maverick-ssh-mcp) · [ARM64](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/LINUX/arm64/maverick-ssh-mcp). Make the binary executable with `chmod +x maverick-ssh-mcp`. |
| Docker | `docker pull jadaptive/maverick-ssh-mcp:latest` |

After installation, run `maverick-ssh-mcp --version` in a new terminal. For a standalone download, add its directory to PATH before starting your MCP client.

**Claude Desktop:** [Download the MCP bundle](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/ALL/ALL/maverick-ssh-mcp.mcpb) and install it through **Settings → Extensions**. The bundle starts the server over stdio. For terminal authentication, install the matching native companion as well. See [Claude Desktop extension setup](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop) and the [MCPB build notes](MANIFEST-MCPB.md).

### 2. Add a local stdio server

Restart the client after installation so it sees any PATH changes.

<details>
<summary><strong>Claude Desktop</strong> — merge into <code>claude_desktop_config.json</code></summary>

```json
{
  "mcpServers": {
    "maverick-ssh": {
      "command": "maverick-ssh-mcp",
      "args": ["--mode", "stdio"]
    }
  }
}
```

</details>

<details>
<summary><strong>VS Code</strong> — save as <code>.vscode/mcp.json</code></summary>

```json
{
  "servers": {
    "maverick-ssh": {
      "type": "stdio",
      "command": "maverick-ssh-mcp",
      "args": ["--mode", "stdio"]
    }
  }
}
```

</details>

<details>
<summary><strong>Cursor</strong> — merge into <code>~/.cursor/mcp.json</code> or <code>.cursor/mcp.json</code></summary>

```json
{
  "mcpServers": {
    "maverick-ssh": {
      "command": "maverick-ssh-mcp",
      "args": ["--mode", "stdio"]
    }
  }
}
```

</details>

The examples use the installed command on PATH.

### 3. Run the Docker HTTP server

Generate a local bearer token and keep it in your shell. It is the password accepted by the built-in OAuth form and can also be sent directly as an `Authorization: Bearer ...` header.

```bash
export MCP_TOKEN="$(openssl rand -hex 32)"
docker run --rm \
  --name maverick-ssh-mcp \
  -p 127.0.0.1:7693:7693 \
  -e MCP_TOKEN \
  -v maverick-ssh-mcp-state:/root/.maverick-ssh-mcp \
  jadaptive/maverick-ssh-mcp:latest
```

The named volume persists optional certificate authentication enrolment, OAuth client registrations, and supported saved credentials at the current `/root/.maverick-ssh-mcp` state path. OAuth authorization codes and issued access tokens remain in memory and expire with the process.

Do **not** publish port 7693 directly to the internet. The loopback binding above is for a client on the same machine. For remote use, terminate TLS at a trusted reverse proxy and configure the public origin with `MCP_OAUTH_ISSUER`.

Use the following URL in clients that support streamable HTTP and OAuth discovery:

<details>
<summary><strong>Cursor HTTP configuration</strong></summary>

```json
{
  "mcpServers": {
    "maverick-ssh": {
      "url": "http://127.0.0.1:7693/mcp"
    }
  }
}
```

</details>

<details>
<summary><strong>VS Code HTTP configuration</strong> — save as <code>.vscode/mcp.json</code></summary>

```json
{
  "servers": {
    "maverick-ssh": {
      "type": "http",
      "url": "http://127.0.0.1:7693/mcp"
    }
  }
}
```

</details>

When the client opens authorization, enter the value of `MCP_TOKEN` on the local browser form. Do not paste that token, an SSH password, a private key, or a passphrase into AI chat.

## First successful task

Use an explicitly authorised, low-privilege test account. In the AI client, ask:

> Connect to the authorised test host `<lab-host>` on port 22 as `<lab-user>`. Verify the SSH host key with me before trusting it. Then investigate disk usage with read-only commands such as `df -h`, identify the fullest mounted filesystem, and do not change files or configuration. Close the SSH connection when finished.

If Maverick does not already know the host key, connection pauses before credentials are sent. Compare the displayed fingerprint with one obtained independently. On a desktop stdio launch, host-key verification and password entry use the same local browser authentication flow. Otherwise run the command shown by the client, for example:

```bash
maverick-auth requests
maverick-auth respond REQUEST_ID
```

For Docker, run the companion inside the same container:

```bash
docker exec -it maverick-ssh-mcp maverick-auth respond REQUEST_ID
```

When any tool returns `operationId` and `pollAfterSeconds`, show each new
`interactionUrl` immediately. Poll only its `pollTool` with that `operationId`
at the suggested interval. Never resubmit the initiating command to get its result.
Stop on `completed`, `failed`, `rejected`, `cancelled`, `expired` or an unavailable operation.

- `ssh_connect_complete` returns the registered `sshHandle`.
- `ssh_operation_status` returns the deferred operation's cached `result`.
- `shell_process_input_complete` confirms delivery with `delivered`. The input goes directly to the process.

The Node continues automatically when the user responds, even if the client stops polling.
Use `ssh_operation_cancel` to cancel pending work. Cancellation cannot undo a command
that has started. Keep credentials and approval decisions outside the chat.

Operational authentication failure logs contain only the terminal reason and a `trace` formed from the first 16 lowercase hexadecimal characters of SHA-256 over the UTF-8 request ID. They do not contain the request ID, approval link, payload, exception, or secret, allowing services to correlate the failure without exposing request data.

![Local browser prompt to verify and save a new SSH host key](docs/images/browser-host-key-verification.png)

![Local SSH authentication prompt showing the destination, host-key fingerprint and retention choice](docs/images/browser-password.png)

### Connection audit events

Embedded runtimes that install `SshToolAudit` observers receive one terminal
`ssh_connect` event per attempt: `Success` immediately after key exchange and
before authentication, or `Failed` when the handshake is rejected or cannot
complete. Its context lists the negotiated KEX, host-key algorithm, and
client-to-server/server-to-client cipher, MAC, and compression algorithms.
Pending authentication, polling, authentication failures, and handle
registration do not duplicate the connection event.

Explicit host-key answers emit `ssh_host_key` with `Success` for
`trust`/`replace` and `Failed` for `reject`. Its context is the OpenSSH-style
`SHA256:` fingerprint of the presented public-key blob. Already-trusted keys,
timeouts, and disconnects are not host-key decisions. Each credential actually
attempted emits `ssh_authentication` with `Success` or `Failed`; the context is
the fixed method name (`password`, `publickey`, `agent`, `ssh-teams`, or
`keyboard-interactive`), followed by the public-key fingerprint for key
methods. Skipped methods, unavailable credentials, prompts, raw keys,
credentials, exceptions, and filesystem paths are excluded. Successful
connections retain the existing connected/disconnected transport metrics once
each.

## Capabilities

The table is derived from `src/main/java/com/jadaptive/mcp/McpToolset.java`. Actual availability depends on transport, policy, managed-access scope, and whether the runtime is embedded. Clients should discover the effective set with MCP `tools/list`; the source no longer assumes a fixed tool count.

| Area | Tools and behaviour |
| --- | --- |
| SSH connections and operations | `ssh_connect`, `ssh_status`, `ssh_close`, `ssh_connect_complete`, `ssh_operation_status`, `ssh_operation_cancel` |
| One-off commands | `ssh_exec` runs a stateless SSH exec request; shell state and working-directory changes do not carry to the next call |
| Persistent shell | `shell_open`, `shell_status`, `shell_close`, `shell_exec`, `shell_execute_and_output`, password-prompt and child-shell flows, plus process read/write/status/cancel tools |
| Managed secrets | `ssh_secret_list`, `ssh_secret_create`, `ssh_secret_delete`, and `shell_process_inject_secret`; `shell_exec` and `shell_execute_and_output` accept a `secrets` object mapping temporary environment names to managed names |
| SFTP | Open/close a session; inspect and change directories; list/stat; create/remove/rename/link/chmod/chown; random-access file open/read/write/close |
| Ephemeral SSH certificates | `sshteam_register`, `sshteam_status`, `sshteam_register_poll`, and `sshteam_revoke_device` in unscoped runtimes connected to [SSH Teams](https://jadaptive.com/sshteam) |
| Version | `get_version` reports installed and cached available versions |
| Tunnels | `tunnel_open_local`, `tunnel_open_remote`, and `tunnel_close` are conditional. The standard open-policy launcher does not expose them while local authentication management is enabled; policy-managed or specially embedded runtimes may register a reduced local-tunnel set |
| SCP and raw sockets | `scp_copy_to`, `scp_copy_from`, and `socket_*` exist for unrestricted embedded runtimes that allow unmanaged local I/O; they are not registered by the standard authenticated launcher |

An MCP handle registry resource is available at `mcp://maverick/handles`.

Command text passed to `ssh_exec` or any `shell_*` tool's `cmd` field is
limited to 4,096 Unicode code points, inclusive. Upload longer commands as a
script with SFTP and run the script by path.

### Managed secrets

Use an authenticated SSH handle with `ssh_secret_create`. Give it a name,
description and scope (`account` by default or `global`). Enter the value in
the masked Secure Relay prompt. Use `ssh_secret_list` on the same connection
to see the effective entries. The standalone server uses the
[configured encryption provider](docs/REFERENCE.md) and fails closed if
secure storage is unavailable.

For example, a script that reads `WP_APP_PASSWORD` from its environment
can be invoked with this `shell_exec` request.

```json
{
  "shellHandle": "<shell handle>",
  "cmd": "python3 wordpress-review.py",
  "secrets": {"WP_APP_PASSWORD": "WORDPRESS_LEEPAINTER"}
}
```

The mapping is explicit. Mentioning a variable in command text alone does
not grant access. Bash and Zsh require SFTP and a shared /tmp namespace.
The client creates an empty private file, opens a descriptor in the existing
shell, unlinks the file and verifies its removal before writing NUL-delimited
values via SFTP. The shell reads data without sourcing a script. Cleanup
restores earlier variables and their export flags, retaining working-directory
changes. Run `scripts/test-managed-secrets-openssh.sh` as an unprivileged user
with OpenSSH installed to exercise the disposable loopback fixture.

For a waiting process use `shell_process_inject_secret` with `processHandle`,
`name` and optional `eol` (default `LF`). It uses the existing secure input
eligibility rules and accepts one line of up to 512 code points. Use
`shell_process_request_input` for a fresh answer. Follow the returned
`pollTool` for deferred operations, then read the process handle.

Managed secret values are encrypted with the same configured HSM as SSH
credentials, are never returned by MCP, and are not accepted in tool
arguments. Creation and deletion use Secure Relay; global creation and every
deletion require a separate human confirmation. Entries default to `ASK`,
which requires an independent approval containing the exact command, trusted
SSH target, and secret names before delivery. A disabled or `DENY`
account-specific entry shadows a global entry. Environment names are strictly
validated and dangerous shell, loader, SSH, Java, MCP, and Maverick names are
reserved. Values are installed only for the command lifetime, output
literal output redaction starts before streams are drained, and uncertain
cleanup closes the terminal. Use trusted commands and hosts. Children can
inherit variables and outlive the command. Output filtering cannot prevent
a program from encoding, copying or transmitting a credential. Use
`MAVERICK_INPUT_OUTPUT=suppress` to withhold process output during use.

ExpectShell methods in `StandardGatedTool` are retained for compatibility, but the current `McpToolset` does not register `expect_*` tools. Older tool names or counts should not be used as current capability claims.

### Secure interactive input

Start with `shell_open` and reuse the handle with `shell_exec`. The command
runs in the current shell, including its working directory and environment.
Use `ssh_exec` only when a separate, stateless SSH command is specifically
needed. It cannot accept input after starting.

Check whether the command needs terminal input or is polling a service.

- **External approval** (GitHub CLI device flow). Share the public HTTPS
  verification URL and the user-facing pairing code directly in chat.
  Never share the underlying device token, private URLs or credentials.
  Poll the same process with `shell_process_read` and check its exit status.
  Do not open an input request, ask for OK or write to the terminal.
- **Terminal input** (Google Cloud asking for a verification code). Send
  the sign-in link through Secure Relay so the returned code goes directly
  to the waiting process. Never request that code in chat.

When the command needs a value from the user, use Secure Relay
on its existing process handle. Each prompt requires a new approval.
No launch flag or command restart is necessary. The same flow works for
a process still running after a `shell_execute_and_output` timeout.

Read the prompt with `shell_process_read`. For terminal input, pass the sign-in URL and instructions in `displayFields` to `shell_process_request_input` with the returned `processHandle`. Show the user only the returned link to the
interaction page. It shows the SSH destination and full command. Check both
before entering the value; the complete command is never truncated. The remote
command receives the one line and can use it as intended. Only approve input
for a host, account and command you trust.

The request can supply a legacy `description` and `links`, or a single
`displayFields` array. A text field has `{"type":"text","value":"..."}` and a
link field has `{"type":"link","label":"...","url":"..."}`. Do not combine
`displayFields` with `description` or `links`; ambiguous requests are rejected.
Text fields become the existing prompt description and link fields become
prompt actions, with at most eight fields and three links. All display content
must be printable. Links must use HTTPS, have an ASCII DNS hostname, contain
no user information, explicit port or fragment, and match any configured host allowlist. Use a slash before a query string.

The response is one masked line of up to 512 characters. Choose `eol` from
`LF` (default), `CR`, `CRLF` or `NONE`. The request lasts 5–300 seconds
(`timeoutSeconds`, default 300), capped by the server interaction timeout.
Poll `shell_process_input_complete` using the operation ID. After `delivered: true`, drain `shell_process_read` and check
`shell_process_status` for the command exit code. The server activates output
protection before writing to stdin:

- `MAVERICK_INPUT_OUTPUT=redact` (the default) performs exact literal
  redaction of each submitted line in terminal output, including split or repeated
  echoes, before output is retained or returned by polling.
- `MAVERICK_INPUT_OUTPUT=suppress` withholds both output streams after
  submission. The alias `strict` has the same effect, and an unknown
  value fails closed to suppression.

Non-secret output and process status remain available. Relay echo matching is literal.
It cannot recognize transformed, encoded, delimiter-inserted, or otherwise
derived versions of a value. Suppression is therefore preferable
when any echo transformation is possible. Rejecting or letting an input request expire closes the waiting terminal.
If the process exits before approval, the request is invalidated. Verify the
current prompt and avoid submitting to a command about to time out. Terminal
input is shared with the remote shell. Completion detection cannot retract
bytes already in transit. Exact echo filtering protects MCP output only,
not shell history, debug logs or other recording on the remote host.

All shell tools and `ssh_exec` also filter command output locally, even without
Relay or Command Intelligence. Recognised credential values become `[redacted]`.
Examples include password assignments, bearer credentials, URL passwords,
private key blocks and selected provider tokens. This is best effort. Avoid
printing secrets. Raw socket and file transfers are outside this filter.

Shell output is buffered until a line ends or the stream closes. Common
interactive prompts can appear earlier. A line over 65,536 UTF-16 code units
is masked in full. Filtering can delay prompts with unusual formatting.

`MAVERICK_INPUT_POLICY` controls command eligibility:

- `user-approved` (the default when neither input variable is configured)
  permits any otherwise authorized, display-safe single-line command.
  The process starts first. Delivering input requires a separate user approval.
- `restricted` permits the exact existing `MAVERICK_INPUT_COMMANDS` entries
  and nothing else. An absent restriction permits normal user-approved flow;
  a present but empty command list denies every command. Commands are matched
  exactly, one per line.
- `disabled` permits no secure-input commands.

If `MAVERICK_INPUT_COMMANDS` is present and `MAVERICK_INPUT_POLICY` is absent,
the list implies `restricted`. An explicit policy takes precedence. Invalid
policy values fail closed. The existing command gate applies in every mode.

`MAVERICK_INPUT_LINK_HOSTS` is an optional case-insensitive hostname allowlist,
one DNS hostname per line. If it is absent, any otherwise valid HTTPS DNS
hostname is accepted. If it is present but empty, no links are accepted. URLs
are caller-supplied display content; they are not discovered from or validated
against process output.

Secure input is for a trusted executable which reads one value from stdin. Do
not approve command interpreters, package-manager hooks, downloaded or
unreviewed scripts, wrappers that execute arbitrary code, or commands whose
output derives secrets. The feature protects delivery from the MCP client and
ordinary PTY echo; it does not make an untrusted remote program or script
safe. The exact input can still be retained or exfiltrated by the program and
may be present in remote process state.

### Ephemeral SSH Certificates

Give AI access to your infrastructure without relying on long-lived SSH keys.

Maverick SSH MCP integrates with [SSH Teams](https://jadaptive.com/sshteam), Jadaptive's SSH identity and access management platform, to authenticate using short-lived SSH certificates. Centrally manage SSH identities, access policies, and certificate issuance without distributing permanent SSH keys.

The free, self-hosted Community Edition Docker appliance lets you use this capability within your own infrastructure. No purchase or hosted subscription is required.

Certificate authentication is optional. Maverick SSH MCP also supports your existing SSH authentication methods.

To get started, follow the [Docker appliance installation instructions](https://docs.jadaptive.com/SSH%20Teams/02-install-with-docker/), then [register Maverick SSH MCP for certificate authentication](https://docs.jadaptive.com/Maverick%20SSH%20MCP/ssh-teams-integration/).

## SSH destination policy

When using saved accounts, call `ssh_connect` with just `{"host":"jlabs"}`.
The server supplies the username and port for a unique permitted account.
Include the exact username when an alias is shared.

The default is **Open**. A raw hostname or IP address requires a username
unless it matches one permitted saved account. Use `host` and `port` separately
or supply `server.example:2222` or `[::1]:2222` as `host`. Omit the port to use the configured alias port or 22 for
a raw host. A matching saved host, port and username take precedence over a
conflicting alias. Direct tokens need an account grant to use stored credentials.
Choose **Strict** to require a configured server alias and account, or
**Localhost** to allow only configured SSH accounts on loopback. With Docker,
loopback is inside the container.

Set `--ssh-destination-policy=open|strict|localhost` or
`MCP_SSH_DESTINATION_POLICY`. The same setting applies to stdio and HTTP.
In Strict and Localhost, named HTTP tokens also require an account grant.
Open mode permits any destination for an otherwise authorised MCP client.

[SSH destination policy documentation](https://docs.jadaptive.com/maverick-ssh-mcp/ssh-destination-policy/)

## Secure Relay

Use [secure_relay_form](docs/SECURE-RELAY.md#asking-for-structured-answers) for non-secret structured input and conditional wizards without starting a command.

[Pair a phone with a self-hosted relay](docs/SECURE-RELAY.md) to review new and changed SSH host keys, approve individual commands and answer private prompts. Enable this explicitly with `--secure-relay` on a single-operator MCP process.

## Where the trust sits

- **Host identity:** Maverick checks the server key against the MCP process user's `~/.ssh/known_hosts` before sending credentials. A new or changed key requires a decision through the configured provider. Revoked keys cannot be approved.
- **Credential custody:** passwords, private-key passphrases, keyboard-interactive replies, and SSH-agent signing use the Maverick process and the configured authentication channel. The AI client receives a connection handle, not the credential.
- **Remote permissions:** host-key checking and credential custody do not limit remote actions. The SSH account can read or change everything its operating-system permissions allow, including through an unrestricted shell. Keep the delegated account low-privilege and scoped for the task.
- **Connection strings:** shell output masks recognised database URIs, URLs with embedded credentials, and common connection settings as `[redacted]`. For example, a later read of a MongoDB assignment displays `MONGO_URI=[redacted]` even outside the original secure-input process. This line-based filter cannot guarantee protection for transformed, multiline, or unrecognised secrets.
- **Conversation boundary:** keeping a credential outside chat does not guarantee that remote secrets cannot be read. Command output, file contents, and directory names may reach the AI provider. Do not expose data the client is not authorised to receive.
- **Optional command policy:** the default launcher uses `open` policy with a confirmation requirement for directly registered delete operations. `strict` and `interactive` policies can constrain SSH destinations, commands, read-only SFTP paths, and permitted local tunnels. A shell command can still change data, and policy metadata or MCP annotations are not a substitute for remote account permissions.
- **MCP metadata:** current tools publish names, descriptions, and input schemas. They do not publish safety annotations, and any client-provided annotation must not be treated as enforcement.
- **HTTP access:** streamable HTTP supports direct bearer tokens with built-in OAuth, or managed named tokens with account grants in Strict and Localhost modes. Managed HTTP access is the default when `MCP_TOKEN` is unset. Use TLS and controlled network exposure for anything beyond loopback.
- **Short-lived access:** if you enable [ephemeral SSH certificates](#ephemeral-ssh-certificates), the certificate authority issues certificates according to your access policies. SSH-agent, key, password, and keyboard-interactive authentication remain available for standalone use.

See the [operational reference](docs/REFERENCE.md) for authentication methods, command policy, credential storage, managed HTTP access, persistence, and update-check controls.

## Tutorials, Articles and Practical Examples

[The Workshop](https://leepainter.com/) is the personal blog of Lee Painter, founder of Jadaptive. It covers practical experiences with SSH, AI-assisted software engineering, and infrastructure management. These articles show how to use Maverick SSH MCP in day-to-day work and explore where SSH access fits into wider engineering workflows.

- [Giving GitHub Copilot SSH Access to Remote Development Environments](https://leepainter.com/giving-github-copilot-ssh-access-to-remote-development-environments/)
- [Your AI Doesn't Need Your SSH Password](https://leepainter.com/your-ai-doesnt-need-your-ssh-password/)
- [From Coding to DevOps: Building the Bridge to Agentic Engineering](https://leepainter.com/from-coding-to-devops-building-the-bridge-to-agentic-engineering/)
- [Did AI Just Kill DevOps?](https://leepainter.com/did-ai-just-kill-devops/)

## Documentation and support

- [Full documentation](https://docs.jadaptive.com/Maverick%20SSH%20MCP/)
- [Glama listing](https://glama.ai/mcp/servers/jadaptive-ltd/maverick-ssh-mcp)

- [Operational reference](docs/REFERENCE.md)
- [Build and development guide](BUILDING.md)
- [Jadaptive](https://jadaptive.com)
- [Downloads and package repositories](https://athene.jadaptive.com)
- [Report a non-security bug](https://github.com/jadaptive-ltd/maverick-ssh-mcp/issues)
- Support: [support@jadaptive.com](mailto:support@jadaptive.com)
- Private security reports: [https://jadaptive.com/security](https://jadaptive.com/security)

## Licence

Maverick SSH MCP is licensed under [GPL-3.0](LICENSE).
