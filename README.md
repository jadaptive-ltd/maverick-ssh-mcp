# Maverick SSH MCP

Maverick SSH MCP gives AI clients access to SSH infrastructure through
[Maverick Synergy](https://github.com/sshtools/maverick-synergy), the Java SSH API
from Jadaptive. It supports one-off commands, persistent shells, and file
operations on the systems you already manage.

## Why we built Maverick SSH MCP

We've spent 25 years building SSH software, from J2SSH to Maverick Synergy.
Maverick SSH MCP brings that experience to a question that comes up as soon as
an AI client can work with real infrastructure. How do you give it useful SSH
access while keeping authentication in your hands?

Maverick resolves SSH credentials in its own process. It can use your existing
SSH configuration, local keys, SSH agent, or SSH Teams enrolment. If a connection
needs your input, you verify the host key or enter the credential in a local
browser or through `maverick-auth`. The AI client gets the connection handle
after authentication. Your password, private key, and passphrase stay outside
the conversation.

## Why use SSH through MCP?

A routine investigation often involves several steps. Check which service is
failing, read its recent logs, then inspect a configuration file. MCP gives the
client dedicated tools for those operations and handles that identify the SSH
connection, shell, and running command.

In a persistent shell, each command has its own process handle. The client can
stream its output, respond to an ordinary prompt, or cancel it while keeping
the shell's working directory and environment for the next command. That gives
the client a clear place to read each command's output, even during a long
operation such as following a log. A command that needs a password can request
it through the separate authentication channel.

## Where the trust sits

Opening an SSH shell in a standard local installation gives the AI client the
command access of the SSH account. Once connected, it can read or change what
that account can reach through the exposed tools. Host-key verification
confirms the server's identity. Credential separation keeps secrets out of the
AI conversation. Neither limits what an authenticated session can do.
Use an SSH account whose permissions match what you're prepared to delegate.

Maverick already has separate control points for destinations and tool calls.
[Managed HTTP access](#managed-http-access) can restrict a bearer token to
specific SSH server and username pairs. The default delete-operation tool
policy applies to the relevant MCP tools. It does not cover equivalent
deletions performed through an unrestricted shell.

The process boundary also assumes you trust the OS account running Maverick.
Other code running as that account may be able to reach its files, SSH agent
and management channel. Use a separate OS account or container when the AI
client can run code on the same host.

Per-command handles give us a place to add local command approval and narrowly
scoped rules in the open-source server. A policy like that would need to cover
both one-off and persistent-shell execution and account for interactive input
and privilege changes. Today the standard local setup does not apply those
rules to each command.

## Features

- SSH connection lifecycle tools (open, inspect, close).
- Stateless one-command execution through SSH exec requests.
- Interactive shell tools for stateful command execution and output streaming.
- ExpectShell tools for command-oriented shell automation with expect-style flows.
- SFTP tools for directory and file operations.
- SCP upload/download tools.
- Local and remote tunnel tools (TCP and Unix sockets).
- SSH Teams integration for OAuth device registration and certificate-based authentication.
- MCP resources for handle registry and destructive-operation policy.
- `get_version` tool for reporting the installed and cached available versions.

## Interactive commands

Open a persistent terminal with `shell_open` using an `sshHandle`. Pass
the returned `shellHandle` to `shell_exec` to start a command and receive
a `processHandle`. Poll `shell_process_read` until `outputDrained` is true. A completed
process remains readable for five minutes. If more than 65,536 characters
accumulate between reads, Maverick discards the oldest output and reports
`outputTruncated`.
For ordinary prompts, use `shell_process_write` with the process handle.
Servers that enforce command mediation disallow interactive process input.
Use `shell_process_status` to inspect a process without consuming output,
and `shell_process_cancel` to interrupt it.

Use `shell_execute_and_output` for a command that needs no additional
input. If it is still running at the timeout, use the returned process
handle to continue. Use `shell_status` to recover the current handle for
a running command or nested shell. `shell_close` closes the terminal or
returns the parent handle when closing a nested shell.

## Local command, file and tunnel policy

The standard launcher defaults to `--command-policy-mode open`, which uses the
ordinary tool policy. Choose `strict` to require a rule for each command,
read-only SFTP path or tunnel. A missing or invalid policy prevents startup.
Choose `interactive` to request approval for unmatched operations. The policy
file defaults to `command-policy.ini` in the persistent state directory. Use
`--command-policy PATH` to override it.

```ini
[default]
allow = uptime
allow = systemctl status *

[deploy@prod.internal]
allow = systemctl restart (nginx|apache|mysql)
filesystem = yes
allow_sftp_path = /home/deploy/*
allow_sftp_path = /opt/someapp/*
tunnel = destination.local:2232
tunnel = destination.remote:*

[lee@other.ssh:2222]
inherit-default = false
allow = systemctl status postgresql
filesystem = no
```

A destination section names the connected SSH username, host and optional port.
An omitted port means 22. Use brackets around an IPv6 address, for example
`[ops@[2001:db8::10]:2222]`. Destination rules inherit `[default]` unless
`inherit-default = false`. In strict mode, a destination needs an applicable
permission before Maverick connects.

Command rules apply to both persistent-shell commands and one-off SSH exec
calls. Match the command name and each argument. `*` means one argument, a
final `**` means any remaining arguments, and parentheses with pipes specify
alternatives for a single argument. Commands use simple whitespace-delimited
tokens. Shell operators, quoting, substitutions and raw process writes are
blocked in both policy modes. An allowed executable still runs with the
remote account's permissions and can exercise its own capabilities.

With `filesystem = yes`, SFTP is read-only. With no path rules this permits
all readable paths. Path rules can also grant read access without an explicit
`yes`. A host's path list replaces the inherited list when present.
`filesystem = no` denies SFTP reads even in interactive mode unless the host
section overrides an inherited setting. An SFTP path can be exact or end in
`/*` to cover a directory and its descendants. Start the SFTP session at an
allowed path when the root is outside the policy. Maverick checks the remote
server's canonical path before opening or listing a resource. Open file handles
can continue to read the file they were granted until closed. Use remote OS
permissions to constrain files, including where other processes can change
the remote filesystem concurrently.

Tunnel rules allow a named TCP destination and either one port or any port on
that destination. In policy mode the tunnel listener is local and loopback-only.
Reverse tunnels, Unix socket forwarding, SFTP writes and raw local I/O are
unavailable in these modes.

In interactive mode, review the exact request and its destination in the local
browser or `maverick-auth`. You can reject it, approve once, save the exact
rule, save the broader rule shown on the prompt, or edit the rule. A saved
rule must match the pending request and is written to its destination section.
After approval the originating MCP client resumes the request with
`ssh_auth_complete`.

## SSH authentication

**Give your AI access to your infrastructure, not your credentials.**

### Ways to sign in

Ask your MCP client to connect with the host, port and SSH username. A clean
stdio installation can connect without registering hosts or creating a
Jadaptive account. Maverick uses the SSH configuration and credentials
available to the OS account running the server.

| Method | How Maverick authenticates | When you need to act |
| --- | --- | --- |
| SSH Teams | Uses an SSH certificate from an enrolled device. | Register the device with your SSH Teams deployment. Device registration uses a browser sign-in. |
| SSH agent | Asks an accessible local agent to sign with an eligible key. | Start or unlock your agent and load the key if needed. |
| Local private key | Uses eligible keys from `~/.ssh/config` or standard identity filenames. | Enter the passphrase in `maverick-auth` if the selected key is encrypted and its passphrase is needed. |
| SSH password | Tries an eligible credential held by the MCP server for the verified SSH destination and account. | Enter a password in `maverick-auth` if Maverick needs one. |
| Keyboard-interactive | Relays SSH server challenges through the configured interaction provider. | Answer the prompts in `maverick-auth`. This can include multiple rounds and one-time codes. |

Maverick tries these providers in the order shown by default. Set
`MAVERICK_SSH_AUTH_METHODS` to an ordered comma-separated subset of
`teams,agent,publickey,password,keyboard-interactive`. Supported SSH config
settings include `Host`, `IdentityFile`, `IdentitiesOnly`,
`PreferredAuthentications` and method enablement settings. Maverick limits
the number of identities it offers.

### Verify the SSH host

Maverick checks the server key against `~/.ssh/known_hosts` in its own SSH
environment before sending credentials. If the key is new or has changed,
open the authentication link or run the indicated terminal command. Compare the
fingerprint with one obtained independently. Choose **Trust and save** for a new
key or **Replace saved key** for a changed key. In the terminal, enter
`trust` or `replace` respectively. Choose **Reject** or enter `reject` to stop.
The terminal asks again after an invalid choice. Revoked keys cannot be approved. If the
known-hosts file is read-only, update it separately.

### Respond in a local browser or terminal

With a desktop stdio installation, Maverick returns an authentication link
for prompts. Open it in a browser on the machine running Maverick SSH MCP.
Review the destination, username and host fingerprint before responding.
The page follows any additional challenges. Once it confirms success, tell
your MCP client to continue.

The browser listener binds to `127.0.0.1` on a port selected by the OS.
The link can submit responses only for its own pending request. Treat it as
private and enter secrets only on the local authentication page.
Set `MAVERICK_AUTH_LOCAL_BROWSER=false` to prefer the terminal command.
Docker, SSH-launched stdio, headless Linux and HTTP deployments use the
terminal flow by default. On a local stdio installation where desktop
detection misses your browser, set `MAVERICK_AUTH_LOCAL_BROWSER=true`.
You can also run `maverick-auth` directly to find the pending request.

For the terminal flow:

1. Run the `maverick-auth respond REQUEST_ID` command shown by your MCP client.
   Use an interactive terminal under the same OS account as the MCP server.
2. Check the destination, username and verified host fingerprint before
   responding. The CLI masks secret input.
3. Once authentication succeeds, tell your MCP client to continue. It can
   retrieve the authenticated connection handle with `ssh_auth_complete`.

Requests expire after five minutes by default. Set
`MAVERICK_AUTH_TIMEOUT_SECONDS` in the server environment to change that.

```sh
maverick-auth instances
maverick-auth requests
maverick-auth respond REQUEST_ID
maverick-auth cancel REQUEST_ID
maverick-auth credentials list
maverick-auth credentials remove CREDENTIAL_ID
```

For a password or private key passphrase, **Use once** is the default. You
can also remember it until the MCP server restarts or [save it securely](#enable-secure-saves)
when a supported Jadaptive HSM provider is available. Keyboard-interactive
responses are single-use. [Managed HTTP access](#managed-http-access) has a
separate administrator-configured account store.

### Password prompts during shell commands

Use `shell_exec_with_password_prompt` or `shell_open_child` when a command
may request a password inside the terminal. Supply the complete command,
such as `sudo systemctl restart nginx` or `su - deploy`, and answer any
password prompt through the configured interaction provider. Existing
`ssh_connect` integrations must remove credential fields and
authentication overrides from their tool calls.

### Interaction providers

Local IPC is the default interaction provider. To use another installed
provider, set `MAVERICK_AUTH_INTERACTION_PROVIDER` to its name. JVM providers
are registered through Java's `ServiceLoader` as implementations of
`com.jadaptive.mcp.InteractionProvider`. Native builds must include the
provider at build time. Derived products can supply an instance directly
using `McpRuntime.enableLocalAuthentication(timeout, provider)`. This takes
precedence over configuration.

Providers receive typed challenges with labelled fields, masking, permitted
retention choices, an expiry, and the verified destination. Responses
identify each field and the exact challenge being answered. The broker owns
expiry, cancellation, replay protection, and the connection. The local CLI
renders those fields in an interactive terminal. The bundled local provider
can also render them in a loopback browser on desktop stdio installations.
SSH Teams browser sign-in is for device registration.

### Enable secure saves

The default, `auto`, offers **Save securely** when a usable current-user
platform store is available. macOS uses Keychain, Windows uses DPAPI, and
Linux desktop uses Secret Service if `/usr/bin/secret-tool` and a D-Bus
session are available. **Use once** remains the default choice. If automatic
setup cannot open the platform store, one-time and session retention remain
available. Set `MAVERICK_AUTH_HSM_PROVIDER=disabled` to turn off secure saves.

A vault opened with a platform provider stays bound to that provider and
key. Keep the same OS account and vault location. Existing vaults configured
with software or hardware providers still require their original settings.
An explicitly configured provider that cannot initialise prevents startup.

| Provider | Configuration |
| --- | --- |
| `keychain`, `dpapi`, `secret-service` | Explicitly select macOS Keychain, Windows DPAPI, or Linux Secret Service. |
| `software` | Defaults to `hsm/ssh-credentials.p12` under the persistent state directory. Set `MAVERICK_AUTH_HSM_KEYSTORE` to override it and provide `MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD` via deployment secrets. Jadaptive HSM manages the keystore. This option also works without desktop services or hardware. |
| `pkcs11` | Set `MAVERICK_AUTH_HSM_PKCS11_CONFIG` to the provider's SunPKCS11 configuration and make its library and token accessible to the server. |
| `windows`, `mac`, `secure-enclave` | Select the corresponding Jadaptive HSM native backend. The host must expose the required hardware or OS key store to the server identity. |
| `jca` | Set `MAVERICK_AUTH_HSM_JCA_PROVIDER` and `MAVERICK_AUTH_HSM_KEYSTORE_TYPE`. Provide the keystore path and password if required by that provider. |
| `gcp-kms` | Set `MAVERICK_AUTH_HSM_GCP_KEY_NAME` and configure Google Application Default Credentials or `MAVERICK_AUTH_HSM_GCP_CREDENTIALS_PATH`. |

The legacy `linux` provider rejects startup because it cannot persist keys. Use `pkcs11` with a provisioned TPM token.

Set `MAVERICK_AUTH_HSM_KEY_LABEL` to override the default
`maverick-ssh-mcp` key label. Configure the required keys and permissions with
the platform provider. Availability depends on the runtime, architecture,
and installed provider libraries.

For Docker, mount a named volume at `/root/.maverick-ssh-mcp`. It holds the
encrypted records under `auth-hsm-vault/` and, for the software HSM, the
default PKCS#12 keystore under `hsm/ssh-credentials.p12`. Enable the software
HSM with `MAVERICK_AUTH_HSM_PROVIDER=software` and supply
`MAVERICK_AUTH_HSM_KEYSTORE_PASSWORD` through your deployment secrets. Keep
that password separate from the volume. Reuse the same named volume and
password when replacing the container. Hardware-backed deployments retain
the same volume and give the replacement container access to the same HSM
key. Use `maverick-auth credentials list` and
`maverick-auth credentials remove ID` for metadata and deletion.

The experimental raw-key vault is excluded from the new store. Remove
`MAVERICK_AUTH_VAULT_KEY_FILE` and enter any previously saved credentials again
after configuring Jadaptive HSM.

### Run the authentication command

| Installation | Terminal command |
| --- | --- |
| Linux DEB or RPM | `maverick-auth` |
| macOS PKG | `maverick-auth` via `/usr/local/bin`. Older packages provide `/Applications/MaverickSSHMCP.app/Contents/MacOS/maverick-auth`. |
| Windows installer | `maverick-auth.cmd` in a new terminal |
| Standalone executable | `maverick-ssh-mcp auth` |
| Standalone Java | Launch the same application with `auth` as the first argument |
| MCPB desktop extension | Install the matching native package as a CLI companion and run it under the same OS account and home directory as the extension |
| Docker | `docker exec -it maverick-mcp maverick-auth` |
| Docker Compose | `docker compose exec maverick-mcp maverick-auth` |

Use matching builds for the extension and companion CLI. The local management
channel is independent of MCP stdio and HTTP. It uses a dynamically assigned
loopback port and an independent secret in an OS-user-private runtime directory.
Run the CLI within the same container for container deployments. No extra
published port is needed. Mount the verified `known_hosts` and only the
required SSH identities into the container user's `.ssh` directory, preferably
read-only. For an agent, mount the Unix socket where supported and set
`SSH_AUTH_SOCK` inside the container. Its permissions must allow the MCP process
to use it. The existing state volume retains SSH Teams registrations across
container replacement.

The management channel trusts the OS identity running the server. Code running
as that same identity may have access to its files, agent and management
channel. Use a separate OS identity or container if the AI can execute code
on the MCP host, including by SSH. Raw local socket, forwarding and SCP
tools are disabled when local authentication management is enabled. Remote
shell and SFTP access still depend on the target account's permissions.

## Persistent storage and upgrades

The default is `~/.maverick-ssh-mcp` on every distribution. Set
`MAVERICK_MCP_STATE_DIR` or pass `--state-dir PATH` to select a different
root. Existing OAuth, managed-access, and HSM-specific path overrides retain
precedence for their respective components. Derived applications can set a
credential root with `McpRuntime.setPersistentStateDirectory(Path)` and
supply their existing OAuth directory and `SshTeamDeviceStore.forPath(Path)`
when constructing the runtime.

Stop existing instances before upgrading. On a standard native upgrade,
Maverick moves `~/.sshteam-mcp` to the new location as a unit, preserving SSH
Teams enrolment, device identity, and keystores. A legacy mount or explicit
override pointing into the old directory can continue in place. If both
default directories contain state, choose the authoritative directory with
`MAVERICK_MCP_STATE_DIR`; Maverick does not merge them.

An existing Docker mapping to `/root/.sshteam-mcp` remains supported. To use
the new mount point, stop the old container and attach the **same named
volume** at `/root/.maverick-ssh-mcp` when creating its replacement. Update
any component-specific environment variable that refers to the old mount
path if you also change the mount point.

Local authentication discovery and IPC state live separately at
`~/.maverick-ssh-mcp-runtime/auth`. The CLI and server use the same path. This
is runtime state and should not be included in persistent backups or
mounted as part of the Docker state volume.

## Run with Docker

```bash
docker run --rm -p 7693:7693 \
  -e MCP_TOKEN=replace-with-token \
  -v maverick-sshteam-data:/root/.maverick-ssh-mcp \
  jadaptive/maverick-ssh-mcp:latest
```

Reuse the named volume across container replacements to keep SSH Teams registrations and saved credentials.

## Version Update Checks

At startup, Maverick SSH MCP reloads the last known available version from
`~/.maverick-ssh-mcp/maverick-ssh-mcp-available-version.json` (or the directory selected by
`MCP_OAUTH_STATE_DIR` / `--oauth-state-dir`). When enabled, the version check connects
to `athene.jadaptive.com` for the latest version metadata. It checks immediately
on startup if the cache is missing, and schedules subsequent checks on a 24-hour
interval with up to two hours of random jitter in either direction. With an
existing cache, it schedules the first check from the cache's modification time.

The `get_version` MCP tool returns `currentVersion` and the cached `availableVersion`.
Checks are best-effort: a network or server failure does not affect other MCP operations.

Disable outbound update checks with either:

```bash
maverick-ssh-mcp --no-update-check
```

```bash
MCP_UPDATE_CHECK=false maverick-ssh-mcp
```

When checks are disabled, an existing cached version is still loaded and exposed by
`get_version`, but no update request is scheduled. The command-line option takes
precedence over the environment variable.

No personally identifiable information is ever sent by the update check. The request
contains only generic JSON request headers, the installed Maverick SSH MCP version in
the User-Agent, the Java system properties `os.name`, `os.arch`, and `os.version`, and
no SSH hosts, usernames, commands, credentials, SSH Team data, or OAuth state. The
version cache is stored only on the local machine.

## Request Debug Logging

- Enable with CLI flag: `--debug-requests`
- Or enable with environment variable: `MCP_DEBUG_REQUESTS=true`
- Logs are written to stderr only, so STDIO MCP payloads on stdout remain unchanged.

### Compose Fragment

```yaml
services:
  maverick-ssh-mcp:
    image: jadaptive/maverick-ssh-mcp:latest
    ports:
      - "7693:7693"
    environment:
      MCP_HOST: 0.0.0.0
      MCP_PORT: 7693
      MCP_TOKEN: ${MCP_TOKEN}
    volumes:
      - maverick-sshteam-data:/root/.maverick-ssh-mcp

volumes:
  maverick-sshteam-data:
```

## Download Locations

All artifacts are available through Jadaptive Athene, our universal repository:

- [Athene repository home](https://athene.jadaptive.com)
- Repository setup docs:
  - [Debian/Ubuntu APT repository setup](https://athene.jadaptive.com/r/debian/jadaptive/)
  - [Red Hat RPM repository setup](https://athene.jadaptive.com/r/rpm/jadaptive/)

Distribution channels:

- Docker:
  - [Docker Hub: `jadaptive/maverick-ssh-mcp`](https://hub.docker.com/r/jadaptive/maverick-ssh-mcp)
- Linux Debian/Ubuntu:
  - Install package `maverick-ssh-mcp`
  - [APT repository setup instructions](https://athene.jadaptive.com/r/debian/jadaptive/)
- Linux Red Hat/Rocky/Alma/Fedora:
  - Install package `maverick-ssh-mcp`
  - [RPM repository setup instructions](https://athene.jadaptive.com/r/rpm/jadaptive/)
- Linux generic binaries:
  - [amd64 executable](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/LINUX/amd64/maverick-ssh-mcp)
  - [arm64 executable](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/0.0.1.26/LINUX/arm64/maverick-ssh-mcp)
- macOS packages (.pkg):
  - [Apple Silicon (aarch64) package](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/MACOS/aarch64/maverick-ssh-mcp.pkg)
  - [Intel (amd64) package](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/MACOS/amd64/maverick-ssh-mcp.pkg)
- Windows executable (.exe):
  - [Windows setup installer (NSIS)](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp-installer/current/WINDOWS/amd64/maverick-ssh-mcp-setup.exe)
  - [amd64 executable](https://athene.jadaptive.com/r/files/jadaptive/maverick-ssh-mcp/current/WINDOWS/amd64/maverick-ssh-mcp.exe)

For development and local build instructions, see `BUILDING.md`.

## HTTP Authentication and OAuth

### Managed HTTP access

HTTP mode uses managed access when `MCP_TOKEN` is unset. Specify
`--managed-access` to use managed access even where a legacy token is still in
the environment. Standard-input/output mode uses the existing local tool policy.

```sh
maverick-mcp access add_account --alias development --host 10.0.22.22 --username coder --password
maverick-mcp access create_token --name Desktop --grant coder@development
maverick-mcp --mode http --host 127.0.0.1
```

Use the printed token as the MCP bearer. In `ssh_connect`, pass the server alias
as `host` and select an allowed username. Repeat `--grant username@alias` to
grant multiple accounts. An empty grant list gives no SSH access.

Run `access accounts` or `access tokens` to inspect metadata. Use
`access rotate_token --id ID` or `access revoke_token --id ID` when a token
needs replacement or removal. Tokens expire after 90 days by default. Set
`--days` when creating one to choose a different expiry. For SSH private keys,
use `--key-file PATH` and optionally `--passphrase` to enter the passphrase
interactively. SSH passwords and private keys are encrypted locally.

Use `MCP_ACCESS_STATE_DIR` or place `--access-state-dir PATH` before `access`
to select the state directory for both the CLI and running server. The default
is `~/.maverick-ssh-mcp/access`. Mount that directory for containers.

### Legacy HTTP access

When `MCP_TOKEN` is configured in HTTP mode, the server exposes MCP OAuth authorization-server discovery, dynamic client registration, authorization-code exchange with PKCE, and bearer-token validation. MCP clients can connect to `http://host:7693/mcp` without separately configuring an OAuth endpoint.

The built-in authorization flow opens a browser form. Enter the same `MCP_TOKEN` value as the password, then select **Allow** or **Reject**. Dynamic client registrations are persisted in `~/.maverick-ssh-mcp/oauth-clients.json`, so MCP clients such as Inspector can reconnect after a server restart without re-registering. Set `--oauth-state-dir` or `MCP_OAUTH_STATE_DIR` to choose another state directory; containers should mount that directory as a volume. Authorization transactions, authorization codes, and issued bearer access tokens remain in memory and are intentionally invalidated on restart.

Direct clients that already send `Authorization: Bearer <MCP_TOKEN>` continue to work. The static token is therefore both the legacy bearer credential and the password for the built-in OAuth form.

```bash
MCP_TOKEN=replace-with-token \
  java -jar target/maverick-ssh-mcp-0.9.0-SNAPSHOT.jar \
  --mode http --host 0.0.0.0 --port 7693
```

For a reverse proxy or published URL, set the externally visible origin with `--oauth-issuer` or `MCP_OAUTH_ISSUER`. It must be the origin clients use to reach the server, for example `https://mcp.example.com`.

Custom authentication flows can implement `com.jadaptive.mcp.oauth.OAuthAuthorizationProvider` and pass it to the public `McpRuntime` constructor. The provider owns the interactive UI or external identity-provider redirects; the runtime continues to own OAuth registration, PKCE, authorization codes and access tokens.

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