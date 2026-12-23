package com.jadaptive.mcp;

import java.io.IOException;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;

import com.jadaptive.mcp.McpRuntime.DirectBearerAccess;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;

/** Gives each direct credential its own protocol sessions and handle namespace. */
final class ScopedMcpBearerTokens implements AutoCloseable {
    @FunctionalInterface
    interface ServerFactory {
        McpSyncServer create(McpServer.SyncSpecification<?> specification, HandleRegistry handles,
                SshConnectionGate gate);
    }

    private final Function<String, DirectBearerAccess> resolver;
    private final java.util.function.Predicate<String> tokenActive;
    private final Supplier<HttpServletStreamableServerTransportProvider> transports;
    private final ServerFactory servers;
    private final Map<String, Endpoint> active = new HashMap<>();
    private final java.util.concurrent.ScheduledExecutorService sweeper =
            Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().name("mcp-token-expiry").factory());
    private boolean closed;

    ScopedMcpBearerTokens(Function<String, DirectBearerAccess> resolver,
            java.util.function.Predicate<String> tokenActive,
            Supplier<HttpServletStreamableServerTransportProvider> transports, ServerFactory servers) {
        this.resolver = java.util.Objects.requireNonNull(resolver);
        this.tokenActive = java.util.Objects.requireNonNull(tokenActive);
        this.transports = transports;
        this.servers = servers;
    }

    void start() {
        sweeper.scheduleWithFixedDelay(this::expire, 1, 1, TimeUnit.SECONDS);
    }

    boolean serve(String bearer, ServletRequest request, ServletResponse response)
            throws IOException, ServletException {
        Endpoint endpoint = resolve(bearer);
        if (endpoint == null) return false;
        request.setAttribute(McpRuntime.AUDIT_ACTOR, new SshToolAudit.Actor("", "Direct token", ""));
        endpoint.transport().service(request, response);
        return true;
    }

    private synchronized Endpoint resolve(String bearer) {
        if (closed) return null;
        DirectBearerAccess access;
        try {
            access = resolver.apply(bearer);
        } catch (RuntimeException exception) {
            return null;
        }
        if (access == null || !access.expiresAt().isAfter(Instant.now())) return null;
        return active.computeIfAbsent(access.id(), id -> {
            var transport = transports.get();
            var handles = new HandleRegistry();
            var server = servers.create(McpServer.sync(transport), handles, access.gate());
            return new Endpoint(access.expiresAt(), transport, handles, server);
        });
    }

    void revoke(String id) {
        Endpoint endpoint;
        synchronized (this) {
            endpoint = active.remove(id);
        }
        if (endpoint != null) endpoint.close();
    }

    private void expire() {
        java.util.List<String> expired;
        synchronized (this) {
            Instant now = Instant.now();
            expired = active.entrySet().stream()
                    .filter(entry -> !entry.getValue().expiresAt().isAfter(now) || !stillActive(entry.getKey()))
                    .map(Map.Entry::getKey).toList();
        }
        expired.forEach(this::revoke);
    }

    private boolean stillActive(String id) {
        try {
            return tokenActive.test(id);
        } catch (RuntimeException exception) {
            return false;
        }
    }

    @Override
    public void close() {
        java.util.List<String> ids;
        synchronized (this) {
            closed = true;
            ids = java.util.List.copyOf(active.keySet());
        }
        sweeper.shutdownNow();
        ids.forEach(this::revoke);
    }

    private record Endpoint(Instant expiresAt, HttpServletStreamableServerTransportProvider transport,
            HandleRegistry handles, McpSyncServer server) {
        void close() {
            handles.close();
            server.close();
        }
    }
}
