package com.jadaptive.mcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

final class BuildVersion {
    private static final String VERSION = load();

    private BuildVersion() {
    }

    static String current() {
        return VERSION;
    }

    private static String load() {
        try (var resource = BuildVersion.class.getResourceAsStream("/maverick-ssh-mcp-version.txt")) {
            if (resource == null) return "DEV_VERSION";
            String version = new String(resource.readAllBytes(), StandardCharsets.UTF_8).strip();
            return version.isEmpty() ? "DEV_VERSION" : version;
        } catch (IOException failure) {
            throw new UncheckedIOException("Could not read the Maverick SSH MCP build version", failure);
        }
    }
}
