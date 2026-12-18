package com.jadaptive.mcp;

import java.io.Closeable;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import com.sshtools.client.SessionChannelNG;
import com.sshtools.client.SshClient;
import com.sshtools.client.scp.ScpClient;
import com.sshtools.client.shell.ExpectShell;
import com.sshtools.client.sftp.SftpClient;
import com.sshtools.client.sftp.SftpHandle;
import com.sshtools.common.forwarding.ForwardingHandle;

public final class HandleRegistry implements Closeable {

    static final Duration AUDIT_TOMBSTONE_RETENTION = Duration.ofMinutes(5);
    static final int AUDIT_TOMBSTONE_LIMIT = 256;

    private boolean closed;
    private final Clock clock;
    private final ThreadLocal<String> currentOwner = new ThreadLocal<>();
    private final ConcurrentMap<String, String> clientOwners = new ConcurrentHashMap<>();
    private final AuditTargetCache auditTargets;

    public HandleRegistry() {
        this(Clock.systemUTC());
    }

    HandleRegistry(Clock clock) {
        this.clock = clock;
        this.auditTargets = new AuditTargetCache(clock);
    }

    <T> T inSession(String owner, java.util.function.Supplier<T> action) {
        String previous = currentOwner.get();
        try {
            currentOwner.set(owner);
            return action.get();
        } finally {
            if (previous == null) currentOwner.remove();
            else currentOwner.set(previous);
        }
    }

    boolean handlesBelongTo(Map<String, Object> args, String owner) {
        return args.entrySet().stream().filter(entry -> entry.getKey().endsWith("Handle"))
                .allMatch(entry -> !(entry.getValue() instanceof String id) || canUse(id, owner));
    }

    private boolean canUse(String id, String owner) {
        String registered = clientOwners.get(id);
        return registered == null || registered.equals(owner);
    }

    String registerSsh(SshClient client, String owner) {
        return inSession(owner, () -> registerSsh(client));
    }

    Map<String, Object> snapshot(String owner) {
        var available = snapshot();
        available.replaceAll((kind, entries) -> ((List<?>) entries).stream()
                .filter(entry -> entry instanceof Map<?, ?> row && canUse(row.get("id").toString(), owner))
                .toList());
        return available;
    }
    private final ConcurrentMap<String, ManagedShellProcess> processes = new ConcurrentHashMap<>();

    synchronized String registerProcess(ManagedShellProcess process) {
        purgeProcesses();
        if (processes.size() >= 128) throw new IllegalStateException("Shell process capacity reached");
        String id = put(processes, process, "process");
        inheritAuditDestination(id, process.shellHandle);
        return id;
    }

    private void purgeProcesses() {
        processes.forEach((id, process) -> {
            if (process.expired()) closeAndRemove(processes, id);
        });
    }

    ManagedShellProcess process(String id) {
        purgeProcesses();
        return id == null ? null : processes.get(id);
    }

    String activeProcess(String terminal) {
        return processes.entrySet().stream().filter(entry ->
                terminal.equals(entry.getValue().terminal) && entry.getValue().active())
                .map(Map.Entry::getKey).findFirst().orElse(null);
    }

    String childShell(String shellHandle) {
        return expectShellParents.entrySet().stream().filter(entry -> shellHandle.equals(entry.getValue()))
                .map(Map.Entry::getKey).findFirst().orElse(null);
    }

    String parentShell(String shellHandle) {
        return expectShellParents.get(shellHandle);
    }

    boolean terminalReserved(String terminal) {
        return elevationPending.contains(terminal);
    }

    private final ConcurrentMap<String, SshClient> sshClients = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, SessionChannelNG> shells = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, ExpectShell> expectShells = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, SftpClient> sftpClients = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, SftpHandle> sftpFiles = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, ForwardingHandle> tunnels = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Socket> sockets = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, ServerSocket> socketListeners = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Instant> created = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> shellSshOwners = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> expectShellOwners = new ConcurrentHashMap<>();
    /** Shell handles started as interactive shells (no command); unmediated input to these is unsafe. */
    private final java.util.Set<String> interactiveShells = ConcurrentHashMap.newKeySet();
    /** Child expect shell handle to its parent expect shell handle (su/sudo). */
    private final ConcurrentMap<String, String> expectShellParents = new ConcurrentHashMap<>();
    /** Privilege-changing command that created a child expect shell. */
    private final ConcurrentMap<String, String> expectShellPrivilegeHops = new ConcurrentHashMap<>();

    String registerSsh(SshClient client) {
        String id = put(sshClients, client, "ssh");
        snapshotSshAuditDestination(id, client);
        var connection = client.getConnection();
        if (connection != null && connection.getDisconnectFuture() != null) {
            connection.getDisconnectFuture().addFutureListener(done -> {
                if (sshClients.containsKey(id)) java.util.concurrent.CompletableFuture.runAsync(() -> closeSsh(id));
            });
        }
        return id;
    }

    String registerShell(SessionChannelNG channel) {
        return registerShell(channel, null);
    }

    String registerShell(SessionChannelNG channel, String sshHandle) {
        return registerShell(channel, sshHandle, false);
    }

    String registerShell(SessionChannelNG channel, String sshHandle, boolean interactive) {
        String shellHandle = put(shells, channel, "terminal");
        if (sshHandle != null) {
            shellSshOwners.put(shellHandle, sshHandle);
            inheritAuditDestination(shellHandle, sshHandle);
        }
        if (interactive) {
            interactiveShells.add(shellHandle);
        }
        return shellHandle;
    }

    String registerExpectShell(ExpectShell shell) {
        return registerExpectShell(shell, null);
    }

    String registerExpectShell(ExpectShell shell, String shellHandle) {
        String expectShellHandle = put(expectShells, shell, "shell");
        if (shellHandle != null) {
            expectShellOwners.put(expectShellHandle, shellHandle);
            inheritAuditDestination(expectShellHandle, shellHandle);
        }
        return expectShellHandle;
    }

    String registerChildExpectShell(ExpectShell shell, String parentExpectShellHandle) {
        return registerChildExpectShell(shell, parentExpectShellHandle, null);
    }

    String registerChildExpectShell(ExpectShell shell, String parentExpectShellHandle, String privilegeCommand) {
        String child = registerExpectShell(shell, expectShellOwners.get(parentExpectShellHandle));
        expectShellParents.put(child, parentExpectShellHandle);
        if (privilegeCommand != null) {
            expectShellPrivilegeHops.put(child, privilegeCommand);
        }
        return child;
    }

    private final java.util.Set<String> elevationPending = ConcurrentHashMap.newKeySet();

    String terminalHandle(Map<String, Object> args) {
        String expect = logicalShellHandle(args);
        return expect == null ? handleArg(args, "shellHandle") : expectShellOwners.get(expect);
    }

    private final Object[] terminalLocks = java.util.stream.IntStream.range(0, 64)
            .mapToObj(index -> new Object()).toArray();

    <T> T useTerminal(Map<String, Object> args, java.util.function.Supplier<T> action,
            java.util.function.Supplier<T> unavailable) {
        String terminal = terminalHandle(args);
        String expect = logicalShellHandle(args);
        if (terminal == null) return action.get();
        synchronized (terminalLocks[Math.floorMod(terminal.hashCode(), terminalLocks.length)]) {
            if (elevationPending.contains(terminal)) return unavailable.get();
            var nested = expectShellParents.keySet().stream()
                    .filter(child -> terminal.equals(expectShellOwners.get(child))).toList();
            if (!nested.isEmpty() && (expect == null || !nested.contains(expect)
                    || expectShellParents.containsValue(expect))) return unavailable.get();
            return action.get();
        }
    }

    Runnable reserveElevation(String terminal) {
        if (!elevationPending.add(terminal)) throw new IllegalStateException("Terminal is busy");
        return () -> elevationPending.remove(terminal);
    }

    boolean nestedExpectShell(String handle) {
        return expectShellParents.containsKey(handle);
    }

    boolean forgetNestedExpectShell(String handle) {
        return closeExpectShellOnly(handle);
    }

    private final ConcurrentMap<String, String> sftpSshOwners = new ConcurrentHashMap<>();

    String registerSftp(SftpClient client) {
        return registerSftp(client, null);
    }

    String registerSftp(SftpClient client, String sshHandle) {
        String id = put(sftpClients, client, "sftp");
        if (sshHandle != null) {
            sftpSshOwners.put(id, sshHandle);
            inheritAuditDestination(id, sshHandle);
        }
        return id;
    }

    private record SftpAuditContext(String sftpHandle, String path) {}
    private final ConcurrentMap<String, SftpAuditContext> sftpAuditContexts = new ConcurrentHashMap<>();

    String registerSftpFile(SftpHandle handle, String sftpHandle, String path) {
        String id = put(sftpFiles, handle, "sftpfile");
        sftpAuditContexts.put(id, new SftpAuditContext(sftpHandle, path));
        inheritAuditDestination(id, sftpHandle);
        return id;
    }

    String sftpAuditPath(Map<String, Object> args) {
        String id = handleArg(args, "sftpFileHandle");
        var context = id == null ? null : sftpAuditContexts.get(id);
        return context == null ? "" : context.path();
    }

    String registerTunnel(ForwardingHandle tunnel) {
        return put(tunnels, tunnel, "tunnel");
    }

    String registerTunnel(ForwardingHandle tunnel, String sshHandle) {
        String id = registerTunnel(tunnel);
        inheritAuditDestination(id, sshHandle);
        return id;
    }

    String registerSocket(Socket socket) {
        return put(sockets, socket, "socket");
    }

    String registerSocketListener(ServerSocket socket) {
        return put(socketListeners, socket, "socketlistener");
    }

    /** Whether the shell handle was opened as an interactive shell (no command). */
    boolean isInteractiveShell(String shellHandle) {
        return shellHandle != null && interactiveShells.contains(shellHandle);
    }

    /**
     * Resolves the trusted execution context for tool arguments from this registry. Only handles
     * known to the registry contribute; caller-supplied host or identity values are never used.
     */
    Optional<ExecutionContext> executionContext(Map<String, Object> args) {
        String expectShellHandle = logicalShellHandle(args);
        var process = process(handleArg(args, "processHandle"));
        if (process != null) expectShellHandle = process.shellHandle;
        String shellHandle = handleArg(args, "shellHandle");
        String sshHandle = handleArg(args, "sshHandle");
        String sftpHandle = handleArg(args, "sftpHandle");
        String sftpFileHandle = handleArg(args, "sftpFileHandle");
        var fileContext = sftpFileHandle == null ? null : sftpAuditContexts.get(sftpFileHandle);
        if (fileContext != null) sftpHandle = fileContext.sftpHandle();
        if (sftpHandle != null) sshHandle = sftpSshOwners.get(sftpHandle);

        String sessionId;
        boolean persistent;
        String operatingSystem = null;
        List<String> privilegeChain = new ArrayList<>();
        if (expectShellHandle != null && expectShells.containsKey(expectShellHandle)) {
            sessionId = expectShellHandle;
            persistent = true;
            ExpectShell shell = expectShells.get(expectShellHandle);
            try {
                operatingSystem = shell.getOsDescription();
            }
            catch (RuntimeException ignored) {
                // OS detection is optional context.
            }
            for (String current = expectShellHandle; current != null; current = expectShellParents.get(current)) {
                String hop = expectShellPrivilegeHops.get(current);
                if (hop != null) {
                    privilegeChain.add(0, hop);
                }
            }
            shellHandle = expectShellOwners.get(expectShellHandle);
            sshHandle = shellHandle == null ? null : shellSshOwners.get(shellHandle);
        }
        else if (shellHandle != null && shells.containsKey(shellHandle)) {
            sessionId = shellHandle;
            persistent = interactiveShells.contains(shellHandle);
            sshHandle = shellSshOwners.get(shellHandle);
        }
        else if (sshHandle != null && sshClients.containsKey(sshHandle)) {
            sessionId = sshHandle;
            persistent = false;
        }
        else {
            return Optional.empty();
        }

        SshClient client = sshHandle == null ? null : sshClients.get(sshHandle);
        String host = client == null ? null : client.getHost();
        int port = client == null ? 0 : client.getPort();
        String identity = null;
        if (client != null) {
            try {
                identity = client.getContext().getUsername();
            }
            catch (RuntimeException ignored) {
                // Identity is optional context.
            }
        }
        return Optional.of(new ExecutionContext(sessionId, sshHandle, host, port, identity, operatingSystem,
                privilegeChain, persistent));
    }

    /**
     * Resolves the immutable destination associated with supplied handles for audit reporting only.
     * Expired or foreign tombstones are not resolved.
     */
    Optional<String> auditTarget(Map<String, Object> args, String owner) {
        if (args == null || owner == null) return Optional.empty();
        String destination = null;
        boolean found = false;
        for (var entry : args.entrySet()) {
            if (!entry.getKey().endsWith("Handle")) continue;
            if (!(entry.getValue() instanceof String id) || id.isBlank()) return Optional.empty();
            found = true;
            Optional<String> audit = auditTargets.target(id, owner);
            if (audit.isEmpty()) return Optional.empty();
            if (destination == null) destination = audit.orElseThrow();
            else if (!destination.equals(audit.orElseThrow())) return Optional.empty();
        }
        return found ? Optional.ofNullable(destination) : Optional.empty();
    }

    private String logicalShellHandle(Map<String, Object> args) {
        String expect = handleArg(args, "expectShellHandle");
        if (expect != null) return expect;
        String shell = handleArg(args, "shellHandle");
        return shell != null && expectShells.containsKey(shell) ? shell : null;
    }

    private static String handleArg(Map<String, Object> args, String name) {
        return args.get(name) instanceof String value && !value.isBlank() ? value : null;
    }

    Optional<SshClient> ssh(String id) {
        return Optional.ofNullable(sshClients.get(id));
    }

    Optional<SessionChannelNG> shell(String id) {
        SessionChannelNG shell = shells.get(id);
        if (shell != null && shell.isClosed()) {
            removeShell(id);
            return Optional.empty();
        }
        return Optional.ofNullable(shell);
    }

    Optional<ExpectShell> expectShell(String id) {
        ExpectShell shell = expectShells.get(id);
        if (shell != null && shell.isClosed()) {
            removeExpectShell(id);
            return Optional.empty();
        }
        return Optional.ofNullable(shell);
    }

    Optional<SftpClient> sftp(String id) {
        return Optional.ofNullable(sftpClients.get(id));
    }

    Optional<SftpHandle> sftpFile(String id) {
        return Optional.ofNullable(sftpFiles.get(id));
    }

    Optional<ForwardingHandle> tunnel(String id) {
        return Optional.ofNullable(tunnels.get(id));
    }

    Optional<Socket> socket(String id) {
        return Optional.ofNullable(sockets.get(id));
    }

    Optional<ServerSocket> socketListener(String id) {
        return Optional.ofNullable(socketListeners.get(id));
    }

    boolean closeSsh(String id) {
        closeOwned(sftpSshOwners, id, this::closeSftp);
        closeOwned(shellSshOwners, id, this::closeShell);
        return closeAndRemove(sshClients, id);
    }

    boolean closeShell(String id) {
        return closeShell(id, "closed");
    }

    boolean closeShell(String id, String processState) {
        boolean closed = closeAndRemove(shells, id);
        closeOwned(expectShellOwners, id, this::closeExpectShellOnly);
        shellSshOwners.remove(id);
        interactiveShells.remove(id);
        processes.values().stream().filter(process -> id.equals(process.terminal))
                .forEach(process -> process.finish(processState, null));
        return closed;
    }

    boolean closeExpectShell(String id) {
        String shellOwner = expectShellOwners.remove(id);
        boolean closed = closeExpectShellOnly(id);
        if (shellOwner != null) {
            closeShell(shellOwner);
        }
        return closed;
    }

    boolean closeSftp(String id) {
        sftpAuditContexts.forEach((file, context) -> {
            if (id.equals(context.sftpHandle())) closeSftpFile(file);
        });
        sftpSshOwners.remove(id);
        return closeAndRemove(sftpClients, id);
    }

    boolean closeSftpFile(String id) {
        sftpAuditContexts.remove(id);
        return closeAndRemove(sftpFiles, id);
    }

    boolean closeTunnel(String id) {
        return closeAndRemove(tunnels, id);
    }

    boolean closeSocket(String id) {
        return closeAndRemove(sockets, id);
    }

    boolean closeSocketListener(String id) {
        return closeAndRemove(socketListeners, id);
    }

    Map<String, Object> snapshot() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("ssh", summarizeSsh());
        map.put("shell", summarize(expectShells));
        map.put("sftp", summarize(sftpClients));
        map.put("sftpfile", summarize(sftpFiles));
        map.put("tunnel", summarize(tunnels));
        map.put("socket", summarize(sockets));
        map.put("socketlistener", summarize(socketListeners));
        return map;
    }

    @Override
    public synchronized void close() {
        closed = true;
        List<String> all = new ArrayList<>();
        all.addAll(expectShells.keySet());
        all.forEach(this::closeExpectShellOnly);
        all.clear();
        all.addAll(shells.keySet());
        all.forEach(this::closeShell);
        processes.keySet().forEach(id -> closeAndRemove(processes, id));
        all.clear();
        all.addAll(sshClients.keySet());
        all.forEach(this::closeSsh);
        all.clear();
        all.addAll(sftpClients.keySet());
        all.forEach(this::closeSftp);
        all.clear();
        all.addAll(sftpFiles.keySet());
        all.forEach(this::closeSftpFile);
        all.clear();
        all.addAll(tunnels.keySet());
        all.forEach(this::closeTunnel);
        all.clear();
        all.addAll(sockets.keySet());
        all.forEach(this::closeSocket);
        all.clear();
        all.addAll(socketListeners.keySet());
        all.forEach(this::closeSocketListener);
    }

    private List<Map<String, Object>> summarizeSsh() {
        List<Map<String, Object>> list = new ArrayList<>();
        sshClients.forEach((id, client) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("connected", client.isConnected());
            row.put("authenticated", client.isAuthenticated());
            row.put("host", client.getHost());
            row.put("port", client.getPort());
            row.put("createdAt", created.get(id));
            list.add(row);
        });
        return list;
    }

    private List<Map<String, Object>> summarize(ConcurrentMap<String, ?> mapRef) {
        List<Map<String, Object>> list = new ArrayList<>();
        mapRef.forEach((id, ignored) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("createdAt", created.get(id));
            list.add(row);
        });
        return list;
    }

    private synchronized <T> String put(ConcurrentMap<String, T> map, T value, String prefix) {
        String id = prefix + "-" + UUID.randomUUID();
        map.put(id, value);
        created.put(id, clock.instant());
        String owner = currentOwner.get();
        if (owner != null) clientOwners.put(id, owner);
        if (closed) {
            closeAndRemove(map, id);
            throw new IllegalStateException("MCP session is closed");
        }
        return id;
    }

    private boolean closeExpectShellOnly(String id) {
        expectShellOwners.remove(id);
        expectShellParents.remove(id);
        expectShellPrivilegeHops.remove(id);
        return closeAndRemove(expectShells, id);
    }

    private void removeShell(String id) {
        if (shells.remove(id) != null) retireAuditDestination(id);
        created.remove(id);
        clientOwners.remove(id);
        shellSshOwners.remove(id);
        interactiveShells.remove(id);
    }

    private void removeExpectShell(String id) {
        if (expectShells.remove(id) != null) retireAuditDestination(id);
        created.remove(id);
        clientOwners.remove(id);
        expectShellOwners.remove(id);
        expectShellParents.remove(id);
        expectShellPrivilegeHops.remove(id);
    }

    private void closeOwned(Map<String, String> owners, String owner, java.util.function.Consumer<String> close) {
        List<String> owned = owners.entrySet().stream()
                .filter(entry -> owner.equals(entry.getValue()))
                .map(Map.Entry::getKey)
                .toList();
        owned.forEach(close);
    }

    private <T> boolean closeAndRemove(ConcurrentMap<String, T> map, String id) {
        T value = map.remove(id);
        created.remove(id);
        clientOwners.remove(id);
        if (value == null) {
            return false;
        }
        retireAuditDestination(id);
        try {
            if (value instanceof ForwardingHandle handle) {
                handle.close();
            }
            else if (value instanceof ScpClient scp) {
                scp.exit();
            }
            else if (value instanceof ExpectShell expectShell) {
                expectShell.close();
            }
            else if (value instanceof Closeable closable) {
                closable.close();
            }
            return true;
        }
        catch (IOException e) {
            return false;
        }
        catch (Exception e) {
            return false;
        }
    }

    private void snapshotSshAuditDestination(String id, SshClient client) {
        String owner = clientOwners.get(id);
        if (owner == null) return;
        String host;
        int port;
        String username;
        try {
            host = client.getHost();
            port = client.getPort();
            username = client.getContext().getUsername();
        }
        catch (RuntimeException ignored) {
            return;
        }
        if (host == null || host.isBlank() || username == null || username.isBlank()
                || host.codePoints().anyMatch(Character::isISOControl)
                || username.codePoints().anyMatch(Character::isISOControl)
                || port < 1 || port > 65535) {
            return;
        }
        String address = host.contains(":") ? "[" + host + "]" : host;
        auditTargets.record(id, owner, username + "@" + address + ":" + port);
    }

    private void inheritAuditDestination(String id, String parentId) {
        if (id != null && parentId != null) auditTargets.inherit(id, parentId, clientOwners.get(id));
    }

    private void retireAuditDestination(String id) {
        auditTargets.retire(id);
    }

    static final class AuditTargetCache {
        private record AuditDestination(String owner, String target) {}
        private record AuditTombstone(AuditDestination destination, Instant expiresAt) {}

        private final Clock clock;
        private final ConcurrentMap<String, AuditDestination> active = new ConcurrentHashMap<>();
        private final Map<String, AuditTombstone> tombstones = new LinkedHashMap<>();

        AuditTargetCache(Clock clock) {
            this.clock = clock;
        }

        void record(String id, String owner, String target) {
            active.put(id, new AuditDestination(owner, target));
        }

        void inherit(String id, String parentId, String owner) {
            AuditDestination destination = active.get(parentId);
            if (destination != null && destination.owner().equals(owner)) active.put(id, destination);
        }

        synchronized void retire(String id) {
            AuditDestination destination = active.remove(id);
            if (destination == null) return;
            Instant now = clock.instant();
            purge(now);
            tombstones.remove(id);
            while (tombstones.size() >= AUDIT_TOMBSTONE_LIMIT) {
                tombstones.remove(tombstones.keySet().iterator().next());
            }
            tombstones.put(id, new AuditTombstone(destination, now.plus(AUDIT_TOMBSTONE_RETENTION)));
        }

        synchronized Optional<String> target(String id, String owner) {
            AuditDestination destination = active.get(id);
            if (destination == null) {
                Instant now = clock.instant();
                purge(now);
                AuditTombstone tombstone = tombstones.get(id);
                destination = tombstone == null ? null : tombstone.destination();
            }
            return destination != null && owner.equals(destination.owner())
                    ? Optional.of(destination.target()) : Optional.empty();
        }

        private void purge(Instant now) {
            tombstones.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
        }
    }
}
