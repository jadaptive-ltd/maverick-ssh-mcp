package com.jadaptive.mcp;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Trusted delivery channel for human interaction with an SSH authentication attempt. */
public interface InteractionProvider {
    /** Select the delivery route before publishing a challenge. */
    default void prepareInteraction(String requestId) {}

    String name();

    AutoCloseable start(Requests requests) throws IOException;

    default String userInstruction(String requestId) {
        return "Complete authentication through the configured interaction provider.";
    }

    default Optional<String> userCommand(String requestId) {
        return Optional.empty();
    }

    /** Optional action URL that the MCP client can present to the user. */
    default Optional<String> userUrl(String requestId) {
        return Optional.empty();
    }

    /** True for providers that asynchronously publish a browser link. */
    default boolean preparesUrl(String requestId) {
        return false;
    }

    /** The trusted provider may inspect each challenge and submit responses until its expiry. */
    interface Requests {
        /** Authenticated forwarding profile, absent for direct or legacy sessions. */
        default Optional<String> bridgeProfile(String requestId) { return Optional.empty(); }

        List<Challenge> pending();
        default void urlReady(String requestId) {}
        Optional<Challenge> find(String requestId);
        boolean respond(String requestId, String challengeId, Map<String, String> values, Retention retention);
        boolean cancel(String requestId);
        default boolean terminate(String requestId, boolean expired) { return cancel(requestId); }
        default String terminalReason(String requestId) { return ""; }
    }

    enum Retention { ONCE, SESSION, SAVED }

    record Field(String id, String label, boolean masked) {}

    record Link(String label, String url) {}
    record InputPrompt(String title, String description, String command, String eol, List<Link> links) {
        public InputPrompt { links = List.copyOf(links); }
    }

    record Challenge(String requestId, String challengeId, String status, String method,
            String host, int port, String username, String hostFingerprint, Instant expiresAt,
            List<Field> fields, List<Retention> retentionOptions, boolean saveFailed, InputPrompt input) {
        public Challenge(String requestId, String challengeId, String status, String method,
                String host, int port, String username, String hostFingerprint, Instant expiresAt,
                List<Field> fields, List<Retention> retentionOptions, boolean saveFailed) {
            this(requestId, challengeId, status, method, host, port, username, hostFingerprint,
                    expiresAt, fields, retentionOptions, saveFailed, null);
        }
        public Challenge {
            fields = List.copyOf(fields);
            retentionOptions = List.copyOf(retentionOptions);
        }
    }
}
