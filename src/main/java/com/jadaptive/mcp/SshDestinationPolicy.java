package com.jadaptive.mcp;

import java.util.Locale;

/** Controls where an MCP client may open SSH connections. */
public enum SshDestinationPolicy {
    OPEN, STRICT, LOCALHOST;

    public static SshDestinationPolicy parse(String value) {
        return valueOf(value.strip().toUpperCase(Locale.ROOT));
    }

    static String loopbackAddress(String host) throws ToolPermissionDenied {
        if ("localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host)) {
            return "127.0.0.1";
        }
        if ("::1".equals(host) || "0:0:0:0:0:0:0:1".equals(host)) {
            return "::1";
        }
        throw new ToolPermissionDenied("SSH destination must be loopback in localhost mode");
    }
}
