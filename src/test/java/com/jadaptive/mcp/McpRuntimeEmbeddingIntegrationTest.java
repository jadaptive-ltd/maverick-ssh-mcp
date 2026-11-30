package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

class McpRuntimeEmbeddingIntegrationTest {

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @TempDir
    Path tempDir;

    @Test
    void customHttpServletUsesOwnedLifecycleWithoutGrantingMcpAccess() throws Exception {
        LifecycleServlet servlet = new LifecycleServlet();
        McpRuntime runtime = runtime(McpRuntime.Mode.HTTP, "static-token");
        runtime.setHttpContextCustomizer(context ->
                context.addServlet(new ServletHolder(servlet), "/embedded"));

        try {
            runtime.start();
            HttpResponse<String> embedded = get(runtime.httpPort(), "/embedded", null);
            assertEquals(200, embedded.statusCode());
            assertEquals("embedded", embedded.body());
            assertTrue(servlet.initialized);

            assertEquals(401, postMcp(runtime.httpPort(), null).statusCode());
            assertThrows(IllegalStateException.class,
                    () -> runtime.setHttpContextCustomizer(context -> { }));
            assertThrows(IllegalStateException.class,
                    () -> runtime.setAdditionalBearerTokenValidator(token -> true));
        }
        finally {
            runtime.close();
        }

        assertTrue(servlet.destroyed);
    }

    @Test
    void acceptsStaticAndRotatingAdditionalBearerTokensIndependently() throws Exception {
        AtomicReference<String> acceptedToken = new AtomicReference<>("additional-token");
        try (McpRuntime runtime = runtime(McpRuntime.Mode.HTTP, "static-token")
                .setAdditionalBearerTokenValidator(
                        token -> token.equals(acceptedToken.get()))) {
            runtime.start();

            assertNotEquals(401, postMcp(runtime.httpPort(), "static-token").statusCode());
            assertNotEquals(401, postMcp(runtime.httpPort(), "additional-token").statusCode());
            assertEquals(401, postMcp(runtime.httpPort(), "wrong-token").statusCode());

            acceptedToken.set("rotated-token");
            assertEquals(401, postMcp(runtime.httpPort(), "additional-token").statusCode());
            assertNotEquals(401, postMcp(runtime.httpPort(), "rotated-token").statusCode());
        }
    }

    @Test
    void configuredRejectingOrThrowingValidatorFailsClosed() throws Exception {
        AtomicBoolean rejectingValidatorCalledWithoutToken = new AtomicBoolean();
        try (McpRuntime runtime = runtime(McpRuntime.Mode.HTTP, null)
                .setAdditionalBearerTokenValidator(token -> {
                    rejectingValidatorCalledWithoutToken.set(true);
                    return false;
                })) {
            runtime.start();

            assertEquals(401, get(runtime.httpPort(), "/mcp", null).statusCode());
            assertFalse(rejectingValidatorCalledWithoutToken.get());
            assertEquals(401, postMcp(runtime.httpPort(), "anything").statusCode());
        }

        try (McpRuntime runtime = runtime(McpRuntime.Mode.HTTP, null)
                .setAdditionalBearerTokenValidator(token -> {
                    throw new IllegalStateException("validation unavailable");
                })) {
            runtime.start();

            assertEquals(401, postMcp(runtime.httpPort(), "anything").statusCode());
        }
    }

    @Test
    void legacyUnauthenticatedHttpRuntimeRemainsOpen() throws Exception {
        try (McpRuntime runtime = new McpRuntime(
                new SshTeamService(SshTeamDeviceStore.forPath(tempDir.resolve("legacy"))),
                new DumbToolGate(),
                McpRuntime.Mode.HTTP,
                "127.0.0.1",
                0,
                "/mcp",
                null)) {
            runtime.start();

            assertNotEquals(401, get(runtime.httpPort(), "/mcp", null).statusCode());
        }
    }

    @Test
    void stdioStartDoesNotInvokeHttpCustomizer() throws Exception {
        AtomicBoolean customized = new AtomicBoolean();
        try (McpRuntime runtime = runtime(McpRuntime.Mode.STDIO, null)
                .setHttpContextCustomizer(context -> customized.set(true))) {
            runtime.start();

            assertFalse(customized.get());
        }
    }

    private McpRuntime runtime(McpRuntime.Mode mode, String token) {
        return new McpRuntime(
                new SshTeamService(SshTeamDeviceStore.forPath(tempDir.resolve("runtime-" + mode))),
                new DumbToolGate(),
                mode,
                "127.0.0.1",
                0,
                "/mcp",
                token,
                false,
                null,
                null,
                tempDir.resolve("oauth-" + mode),
                false);
    }

    private static HttpResponse<String> get(int port, String path, String token) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + port + path)).GET();
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> postMcp(int port, String token) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + port + "/mcp"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{}"));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static final class LifecycleServlet extends HttpServlet {

        private boolean initialized;
        private boolean destroyed;

        @Override
        public void init() throws ServletException {
            super.init();
            initialized = true;
        }

        @Override
        protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write("embedded");
        }

        @Override
        public void destroy() {
            destroyed = true;
            super.destroy();
        }
    }
}
