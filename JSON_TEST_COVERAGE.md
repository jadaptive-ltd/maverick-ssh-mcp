# Post-native JSON regression coverage

The packaged `maverick-ssh-mcp --check-json` runs
[`MaverickJsonCheck`](src/main/java/com/jadaptive/mcp/MaverickJsonCheck.java), with a
matching JVM regression in
[`MaverickJsonCheckTest`](src/test/java/com/jadaptive/mcp/MaverickJsonCheckTest.java).
All fixtures are synthetic and all files use a temporary directory that is removed
when the check finishes.

| JSON area | Production paths | Assertions |
| --- | --- | --- |
| External SSH Teams/HSM bindings | [`TeamsStoreCheck`](src/main/java/com/jadaptive/mcp/TeamsStoreCheck.java), `SshTeamsDeviceStore`, `SshTeamsService` | legacy default and credentials, encryption, proof-key and registration reopen |
| SSH persistence and grants | [`AccessJsonCheck`](src/main/java/com/jadaptive/mcp/AccessJsonCheck.java), `FileLocalAccessStore`, `SshServerAccess`, `DirectMcpTokens` | populated account, nullable credentials, legacy grant ID, encrypted reopen, token authentication/revocation, malformed-state preservation |
| Credential vault and HSM config | `AuthHsmConfiguration.open`, `AuthCredentialVault.save/read` | software provider reopen, encrypted envelope, nullable/list fields, rejected legacy setting |
| Managed secret vault | `ManagedSecrets`, `AuthHsmConfiguration.openManagedSecrets` | encrypted metadata/value persistence, normalized account reopen, and value-free persisted/listed representations |
| OAuth registration persistence | [`OAuthJsonCheck`](src/main/java/com/jadaptive/mcp/oauth/OAuthJsonCheck.java), `OAuthClientStore` | exact registration representation, client reopen, empty redirects and null root rejection |
| MCP protocol | [`ProtocolJsonCheck`](src/main/java/com/jadaptive/mcp/ProtocolJsonCheck.java), external `McpJsonMapper`, `McpToolsetHelpers` | schema definitions/required flags, typed request/result round trips, nullable structured result, denied result |
| Structured AI forms | `AiForm`, `InteractionJsonCheck` | schema round trip, allowed submitted fields, validated result |
| Interaction responses | [`InteractionJsonCheck`](src/main/java/com/jadaptive/mcp/InteractionJsonCheck.java), `LocalInteractionProvider.form` | nested prompt/link/field shape, retention values |
| Legacy update cache | `UpdateService.versionFromJson` | string and null versions, malformed JSON rejection |

The compiled executable runs at `process-classes`. `--check-json` is not
behind a test profile and therefore continues to run with `-DskipTests`.

## Additional checks

- `LocalAccessCommand` renders the allowed accounts for an issued token.
- `MaverickAuth` reads local instance metadata. `SshAuthenticationBroker` produces the vault lookup key and saved credential metadata.
- `McpOAuthServlet` decodes a client registration with the MCP mapper and its production generic type.

## Explicit gaps

The offline check excludes HTTP transport frames, the OAuth servlet's
live authorization-code exchange, or `MaverickAuth` browser/CLI callbacks because
those paths require an HTTP peer or terminal interaction. Platform keychains,
DPAPI, PKCS#11, cloud KMS, and live SSH servers are also intentionally not
contacted. The native check uses the software HSM.
