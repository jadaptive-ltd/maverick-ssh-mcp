package com.jadaptive.mcp;

import java.io.IOException;

/** Broad offline JSON regression check for the packaged native executable. */
public final class MaverickJsonCheck {
    private MaverickJsonCheck() {}

    public static void run() throws IOException {
        try {
            if (!"TOKEN=[redacted]".equals(CredentialRedactor.redact("TOKEN=fixture")))
                throw new IOException("Credential redaction check failed");
            TeamsStoreCheck.run();
            AccessJsonCheck.run();
            var protocol = McpRuntime.createJsonMapper();
            ProtocolJsonCheck.run(protocol);
            InteractionJsonCheck.run();
            com.jadaptive.mcp.oauth.OAuthJsonCheck.run(protocol);
        } catch (IOException failure) {
            throw failure;
        } catch (Exception failure) {
            throw new IOException("Maverick JSON check failed", failure);
        }
    }
}
