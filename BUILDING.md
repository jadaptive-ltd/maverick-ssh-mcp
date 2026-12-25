# Building Maverick SSH MCP

This page contains development-focused build and local run instructions.

## Prerequisites

- Java 21+
- Maven 3.9+
- Docker (optional, for image testing)

## SSH authentication dependency

Use Maverick Synergy 3.2.2-SNAPSHOT built from `cf52127` or a compatible later revision.
Older snapshots with the same version lack `SshClient.authenticate(Duration, ClientAuthenticator)`.
Run `mvn -U -Dtest=LocalSshAuthenticationTest test` after refreshing Synergy.
The authentication service checks which methods the server supports at each step.
Calling the deprecated `getAuthenticationMethods()` switches to the incompatible legacy client.

## Build and Test

```bash
mvn -q test
mvn -q package
```

## Run for Development (No Native Build)

### Option 1: Run with Maven Exec

```bash
# STDIO mode
mvn -q exec:java -Dexec.args="--mode stdio"

# Streamable HTTP mode
mvn -q exec:java -Dexec.args="--mode http --host 0.0.0.0 --port 7693 --endpoint /mcp"

# HTTP mode with Bearer token authentication and the built-in OAuth form
MCP_TOKEN=my-secret-token mvn -q exec:java -Dexec.args="--mode http --host 0.0.0.0 --port 7693 --endpoint /mcp"
```

OAuth-capable MCP clients discover the form flow from the protected `/mcp` endpoint. For a reverse proxy, add `--oauth-issuer https://mcp.example.com` or set `MCP_OAUTH_ISSUER` so discovery metadata advertises the externally reachable origin.

### Option 2: Launch with Classpath

```bash
mvn -q dependency:copy-dependencies -DoutputDirectory=target/dependency

java \
  -cp "target/classes:target/dependency/*" \
  com.jadaptive.mcp.MaverickMcpApplication \
  --mode stdio
```

### Option 3: Run the Packaged JAR

```bash
mvn -q package
java -jar target/maverick-ssh-mcp-0.0.1-SNAPSHOT.jar --mode stdio
```

## Native Image Build

The native profile runs the compiled executable with `--check-json` at
`process-classes`, including builds with `-DskipTests`. A failure blocks
packaging. The check uses a disposable SSH Teams store with synthetic data.
It reads existing JSON, saves encrypted credentials and a proof key, reopens
the store and verifies the same registration status used by SSH Tools.

When updating SSH Teams dependencies, check the actual binary names of
Jackson-bound classes against `META-INF/native-image/com.jadaptive/maverick-mcp/reachability-metadata.json`.
Keep the SSH Teams entries while deployed library versions omit their own metadata.
Run `SshTeamDeviceStoreTest` and a clean native build. A JVM test alone cannot
prove the native executable can read saved registrations.


```bash
mvn -Pnative-image -DskipTests package
```

## Docker Development

Build local image:

```bash
docker build -t maverick-ssh-mcp:local .
```

Run local image:

```bash
docker run --rm -p 7693:7693 \
  -v maverick-sshteam-data:/root/.maverick-ssh-mcp \
  maverick-ssh-mcp:local
```

Run local image with endpoint authentication:

```bash
docker run --rm -p 7693:7693 \
  -e MCP_TOKEN=my-secret-token \
  -v maverick-sshteam-data:/root/.maverick-ssh-mcp \
  maverick-ssh-mcp:local
```

The named volume persists SSH Team credentials across container runs. Omit it if you are not testing SSH Team authentication.

## Runtime Notes

- Endpoint authentication is enabled when `MCP_TOKEN` is set.
- OAuth metadata, dynamic client registrations, authorization state and issued access tokens are available only for the runtime lifetime.
- The OAuth form uses `MCP_TOKEN` as its password; direct static bearer-token clients remain supported.
- Set `MCP_OAUTH_ISSUER` or `--oauth-issuer` when the externally visible origin differs from the bind address.

## Jenkins publication channels

Develop uploads native downloads and the MCP bundle to the Athene Files
package `maverick-ssh-mcp-develop`. The Windows installer uses
`maverick-ssh-mcp-develop-installer`. Use each package's `current` alias
for the latest development download. DEB and RPM builds are available as
downloads and stay out of the production package-manager repositories.

Jenkins publishes from main, master, and release branches to the production
Athene destinations. For a manual Maven production deployment, select those
destinations with `-Dathene.channel=production`. Docker publishes a build
version on every branch and uses the `develop` or `latest` moving tag on
the corresponding publication branch.

See [native JSON test coverage](JSON_TEST_COVERAGE.md). Extend the executable check and the coverage table whenever a JSON reader or writer changes.

## Credential detection rules

`GitleaksRules.java` is a checked-in subset of the [v8.24.3 rules](https://github.com/gitleaks/gitleaks/blob/v8.24.3/config/gitleaks.toml)
(SHA-256 `8f393899dbdc67e4eae580909e496acab9cf3a75aacfb6fac56b6eb16bb9e051`).
The build needs no Go runtime or rule download. Keep the bundled MIT notice.
When refreshing, review each named rule, its keywords, entropy, group and
exclusions. Only ASCII tokens with zero or one capture and secret-level regex
exclusions are supported. File-path exclusions do not apply to terminal output.
Run CredentialRedactorTest, the shell tests and the native check after updates.
