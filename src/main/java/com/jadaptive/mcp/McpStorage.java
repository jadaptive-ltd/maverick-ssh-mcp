package com.jadaptive.mcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;

/** Resolves product state while preserving configured component paths and legacy mounts. */
public final class McpStorage {
    private McpStorage() {}

    public static Path persistentDirectory() {
        return persistentDirectory(null);
    }

    public static Path persistentDirectory(Path override, Path... componentPaths) {
        try {
            return resolve(Path.of(System.getProperty("user.home")), System.getenv(), override, componentPaths);
        } catch (IOException exception) {
            throw new UncheckedIOException("Could not resolve Maverick SSH MCP storage", exception);
        }
    }

    static synchronized Path resolve(Path home, Map<String, String> environment, Path override, Path... componentPaths)
            throws IOException {
        if (override != null) return override;
        Path explicit = configuredPath(environment, "MAVERICK_MCP_STATE_DIR");
        if (explicit != null) return explicit;
        Path legacy = home.resolve(".sshteam-mcp");
        Path current = home.resolve(".maverick-ssh-mcp");
        if (!Files.exists(legacy, LinkOption.NOFOLLOW_LINKS)) return current;
        if (!Files.isDirectory(legacy)) throw new IOException("Legacy state path is not a directory");
        for (String setting : new String[] {
                "MCP_OAUTH_STATE_DIR", "MCP_ACCESS_STATE_DIR", "MAVERICK_AUTH_HSM_KEYSTORE"
        }) {
            Path path = configuredPath(environment, setting);
            if (within(path, legacy)) return legacy;
        }
        String runtimeOverride = System.getProperty("maverick.auth.directory");
        if (runtimeOverride != null && within(Path.of(runtimeOverride), legacy)) return legacy;
        for (Path path : componentPaths) {
            if (within(path, legacy)) return legacy;
        }
        if (Files.isSymbolicLink(legacy)) return legacy;
        boolean hasLegacyData = hasEntries(legacy);
        boolean hasNewData = hasEntries(current);
        if (hasLegacyData && hasNewData) {
            throw new IOException("Both state directories contain data. Set MAVERICK_MCP_STATE_DIR to select one.");
        }
        if (hasNewData) return current;
        if (isMount(legacy)) return legacy;
        if (Files.exists(current, LinkOption.NOFOLLOW_LINKS)) return hasLegacyData ? legacy : current;
        try {
            return Files.move(legacy, current, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.NoSuchFileException exception) {
            if (Files.isDirectory(current) && !Files.exists(legacy)) return current;
            throw exception;
        } catch (java.nio.file.AtomicMoveNotSupportedException exception) {
            return legacy;
        }
    }

    public static Path oauthDirectory(Path persistentDirectory) {
        Path explicit = configuredPath(System.getenv(), "MCP_OAUTH_STATE_DIR");
        return explicit != null ? explicit : persistentDirectory != null ? persistentDirectory : persistentDirectory();
    }

    static Path configuredPath(Map<String, String> environment, String name) {
        String value = environment.get(name);
        return value == null || value.isBlank() ? null : Path.of(value.trim());
    }

    private static boolean within(Path path, Path directory) {
        return path != null && path.toAbsolutePath().normalize().startsWith(directory.toAbsolutePath().normalize());
    }

    private static boolean hasEntries(Path directory) throws IOException {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) return false;
        try (var children = Files.list(directory)) {
            return children.findAny().isPresent();
        }
    }

    private static boolean isMount(Path directory) throws IOException {
        Path mounts = Path.of("/proc/self/mountinfo");
        if (!Files.isReadable(mounts)) return false;
        String mount = directory.toRealPath().toString().replace("\\", "\\134")
                .replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012");
        try (var lines = Files.lines(mounts)) {
            return lines.map(line -> line.split(" ", 6)).anyMatch(parts -> parts.length > 4 && parts[4].equals(mount));
        }
    }
}
