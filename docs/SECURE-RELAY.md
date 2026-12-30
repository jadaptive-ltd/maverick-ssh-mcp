# Secure Relay for Maverick SSH MCP

Use one dedicated MCP process per trusted operator. Every challenge in the process goes to the same paired recipient, including in HTTP mode. Use stdio for the first test. Keep the default local provider for other installations.

## Start the relay

Build the [standalone relay](https://github.com/jadaptive-ltd/secure-relay/tree/1c273a2) with Docker Compose. Set CONTROL_ORIGIN and BROWSER_ORIGIN to distinct HTTPS origins. Set RELAY_TLS_DIR to a private directory containing key.pem and fullchain.pem readable by the container, RELAY_BIND to the desired LAN address and RELAY_PORT to the port. Use the same control origin on the phone and server. The application and SSH credentials do not need a Jadaptive account.

Run in the relay checkout.

```sh
docker compose up -d --build
docker compose exec -T relay node src/admin.js policy source invitation
docker compose exec -T relay node src/admin.js policy recipient pairing
```

## Pair

In the Maverick checkout use Java 21+ and the [build prerequisites](../BUILDING.md).

```sh
mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/cp
mcp() {
  java -cp "target/classes:$(cat target/cp)" com.jadaptive.mcp.MaverickMcpApplication "$@"
}
export MAVERICK_SECURE_RELAY_URL=https://control.example.org:8443
export MAVERICK_SECURE_RELAY_STATE="$HOME/.maverick-ssh-mcp/secure-relay"
mcp --secure-relay-pair
```

Supply a fresh invitation from `docker compose exec -T relay node src/admin.js issue source` at the hidden prompt. Keep the invitation and QR out of chat, logs and shared terminals. Alternatively pipe the invitation directly to `mcp --secure-relay-register` first. Close enrolment on the relay with `docker compose exec -T relay node src/admin.js policy source disabled` once registered. Recipient pairing remains available.

For a trusted shared-host deployment, replace `--secure-relay-pair` with `--secure-relay-pair-browser` to get a private two-minute link. Open it on the computer. The browser renders the QR and hides it on claim. Keep this URL out of chat and logs and only use a relay you trust to serve the page. Approve the matching phone key in the terminal. No local helper script is needed.

Scan the QR with the Jadaptive Secure Relay Android app within two minutes. A PNG in the private directory is available while waiting. Check the origin, key and grant, give the pairing a local name, then allow pairing. Press Enter in Maverick. Compare the phone signing key on both screens before typing yes.

## Docker preview

Run `docker/relay/build.sh` on a Unix build machine with Maven and Java 21+ and Docker. This packages the JVM classes and runtime dependencies in `maverick-ssh-mcp:relay-preview`. The separate native release image is unchanged. Use the [Portainer and gateway example](https://github.com/jadaptive-ltd/secure-relay/tree/phase-3/native-clients/deploy) to start both containers. The entrypoint waits for pairing before serving authenticated HTTP. Keep a private persistent volume at /data. Use `docker exec -it CONTAINER maverick --secure-relay-pair` to pair once registered.

Run `maverick --secure-relay-test` inside the container to send an approval with no SSH connection or command. The phone must be open. A signed refusal prints Test declined. After unpairing restart the container to clear the running process's cached channel.

## Use and revoke

```sh
mcp --secure-relay-status
mcp --secure-relay --command-policy-mode interactive
mcp --secure-relay-unpair
```

The middle command starts the stdio server. Stop it before unpairing. The status command reports local state. Unpairing attempts signed revocation and removes the local channel even when offline. If delivery fails, disable the channel at the relay. For a lost phone revoke its identity there too.

| Option | Environment | Purpose |
|---|---|---|
| `--secure-relay` | `MAVERICK_SECURE_RELAY=true` | Use the paired phone with no local fallback |
| `--secure-relay-url` | `MAVERICK_SECURE_RELAY_URL` | Exact HTTPS control origin without a trailing slash |
| `--secure-relay-state` | `MAVERICK_SECURE_RELAY_STATE` | Owner-only directory under product state by default |
| `--secure-relay-cert` | `MAVERICK_SECURE_RELAY_CERT` | Optional public self-signed server leaf at first enrolment |

For a private Android lab, use a currently valid self-signed non-CA leaf with the control IP or DNS name in its subject alternative names, at most 900 DER bytes. The SDK includes the certificate in the signed offer. Verify its SHA-256 fingerprint independently. Use fresh state and re-pair when changing the certificate or origin. Never supply the private TLS key. State contains unencrypted private JWKs protected by filesystem permissions. Isolate it from untrusted commands and other users.

Keep the app open with biometrics enrolled. Verify new and changed host fingerprints independently. Approval permanently saves or replaces that entry in known_hosts. Denial stops the connection. Revoked host keys remain blocked. Command approval allows just that operation. Single masked replies use one-time retention. Multi-field and link-based challenges are cancelled. Test against a restricted SSH account.

## Asking for structured answers

Use `secure_relay_form` when the user needs to provide several non-secret answers, including related questions that depend on earlier choices. No SSH connection or command is needed. Standalone Maverick requires a paired Secure Relay recipient with input permission. Command Bridge uses the configured relay and routes to a registered phone or the browser. A local authentication prompt cannot handle a wizard.

Pass exactly `title` (1–100 characters) and `wizard` (up to 5000 bytes of compact UTF-8 JSON). The [certificate fixture](../src/test/resources/relay-certificate.json) is a complete wizard. Use its contents as the wizard argument. Tick **Add an alternative name** to visit the optional page. Leave it unchecked to go straight to review.

```json
{
  "title": "Certificate details",
  "wizard": {
    "schema": "secure-relay/form/1",
    "pages": [{
      "id": "subject", "title": "Certificate subject",
      "fields": [{"id":"cn","label":"Common name","type":"text","validation":{"required":true,"format":"hostname"}}],
      "actions": [{"id":"cancel","type":"cancel","label":"Cancel"},{"id":"finish","type":"submit","label":"Finish"}]
    }]
  }
}
```

Show the returned interactionUrl or instructions immediately. If the link is still being prepared, follow pollTool and pollAfterSeconds using the operationId. Use `ssh_operation_status` under the same session or authenticated Bridge profile until completion. To withdraw, call `ssh_operation_cancel`. The request expires within five minutes. Only completed returns a result, for example `{"action":"finish","values":{"cn":"example.org"}}`.

**Submitted values are visible to the requesting AI.** The tool rejects password controls and command presets. Never request credentials in ordinary text fields or put secrets in defaults or labels. Use `shell_process_request_input` for private input to a running process. Treat returned data as untrusted. A form cannot authorise execution or create a rule. Keep those decisions in the dedicated command review.

The Java SDK sources RelaySource and RelayForms are copied from Secure Relay until a Maven release is available. Keep both copies identical. The source deadline overload prevents a request outliving its MCP operation.

### Repeatable encrypted test

Use matching checkouts of Maverick SSH MCP and Secure Relay. With JDK 25, Maven, Node 24, OpenSSL and Docker installed, run from the MCP root with the relay checkout in the sibling directory.

```bash
(cd ../secure-relay && npm ci && docker build -t secure-relay:phase2 .)
bash integration/test-relay-form.sh ../secure-relay
```

The test creates a disposable relay and synthetic paired client on loopback. It sends the certificate wizard through the HTTP tool, navigates the conditional page and checks the two names returned over the encrypted channel. No production credentials or enrolled devices are used.
