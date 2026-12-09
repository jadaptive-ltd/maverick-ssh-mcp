package com.jadaptive.mcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Map;

/** Resolves product state while preserving configured component paths and legacy mounts. */
public final class McpStorage {
    private static final String MIGRATION_MARKER = ".legacy-state-migrated";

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
        boolean currentExists = Files.exists(current, LinkOption.NOFOLLOW_LINKS);
        if (currentExists && Files.isSameFile(legacy, current)) return current;
        boolean hasLegacyData = hasEntries(legacy);
        if (currentExists && completedMigration(legacy, current)) return current;
        boolean hasNewData = currentExists && hasEntries(current, isMount(current));
        if (hasLegacyData && hasNewData) {
            throw new IOException("Both state directories contain data: " + legacy + " and "
                    + current + ". Set MAVERICK_MCP_STATE_DIR to select one.");
        }
        if (currentExists) {
            if (hasLegacyData) migrateIntoExistingDirectory(legacy, current);
            return current;
        }
        if (isMount(legacy)) return legacy;
        try {
            return Files.move(legacy, current, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.NoSuchFileException exception) {
            if (Files.isDirectory(current) && !Files.exists(legacy)) return current;
            throw exception;
        } catch (java.nio.file.AtomicMoveNotSupportedException exception) {
            return legacy;
        }
    }

    private static boolean completedMigration(Path legacy, Path current) throws IOException {
        Path marker = current.resolve(MIGRATION_MARKER);
        return Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS)
                && Files.readString(marker).equals(legacy.toRealPath().toString());
    }

    private static void migrateIntoExistingDirectory(Path legacy, Path current) throws IOException {
        if (!Files.isSymbolicLink(current) && !isMount(legacy) && !isMount(current)) {
            try {
                Files.move(legacy, current, StandardCopyOption.ATOMIC_MOVE);
                return;
            } catch (java.nio.file.AtomicMoveNotSupportedException | AccessDeniedException | java.nio.file.FileAlreadyExistsException ignored) {
                // The filesystem cannot replace the destination directory atomically.
            }
        }
        // Mount points cannot be replaced. Copy without overwriting any destination entry.
        // Record completion only once all data is present, and retain the source as a backup.
        Path marker = current.resolve(MIGRATION_MARKER);
        var copied = new ArrayList<Path>();
        try (var paths = Files.walk(legacy)) {
            for (Path source : (Iterable<Path>) paths.skip(1)::iterator) {
                Path target = current.resolve(legacy.relativize(source));
                Files.copy(source, target, LinkOption.NOFOLLOW_LINKS, StandardCopyOption.COPY_ATTRIBUTES);
                copied.add(target);
            }
            Path record = Files.createTempFile(current, ".migration-", ".tmp");
            copied.add(record);
            Files.writeString(record, legacy.toRealPath().toString());
            Files.move(record, marker, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException | UncheckedIOException failure) {
            for (Path target : copied.reversed()) {
                try {
                    Files.deleteIfExists(target);
                } catch (IOException cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
            }
            throw failure;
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
        return hasEntries(directory, false);
    }

    private static boolean hasEntries(Path directory, boolean mounted) throws IOException {
        try (var children = Files.list(directory)) {
            for (var entry : (Iterable<Path>) children::iterator) {
                if (mounted && entry.getFileName().toString().equals("lost+found")
                        && Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS) && !hasEntries(entry)) {
                    continue;
                }
                return true;
            }
            return false;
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
