package com.jadaptive.mcp;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;

final class FallbackInteractionProvider implements InteractionProvider {
    private final InteractionProvider local;
    private final InteractionProvider alternative;
    private final BooleanSupplier available;
    private final Map<String, Boolean> routes = new ConcurrentHashMap<>();
    private Requests requests;

    FallbackInteractionProvider(InteractionProvider local, InteractionProvider alternative, BooleanSupplier available) {
        this.local = local;
        this.alternative = java.util.Objects.requireNonNull(alternative);
        this.available = available;
    }

    @Override
    public String name() {
        return "local-with-alternative";
    }

    @Override
    public boolean secureReview(String id) {
        return remote(id) && alternative.secureReview(id);
    }

    @Override
    public boolean supportsForms(String id) {
        return remote(id) && alternative.supportsForms(id);
    }

    private boolean remote(String id) {
        return routes.computeIfAbsent(id, ignored -> available.getAsBoolean());
    }

    @Override
    public AutoCloseable start(Requests requests) throws IOException {
        this.requests = requests;
        AutoCloseable terminal = local.start(filtered(false));
        try {
            AutoCloseable remote = alternative.start(filtered(true));
            return () -> {
                try { remote.close(); } finally { terminal.close(); }
            };
        } catch (IOException | RuntimeException failure) {
            try { terminal.close(); } catch (Exception closing) { failure.addSuppressed(closing); }
            throw failure;
        }
    }

    private Requests filtered(boolean remote) {
        return new Requests() {
            public List<Challenge> pending() {
                routes.keySet().removeIf(id -> requests.find(id).isEmpty());
                return requests.pending().stream().filter(challenge -> remote(challenge.requestId()) == remote).toList();
            }

            public Optional<Challenge> find(String id) {
                return requests.find(id).filter(challenge -> remote(id) == remote);
            }

            @Override
            public Requester requester(String id) {
                return find(id).isPresent() ? requests.requester(id) : null;
            }

            @Override
            public Optional<String> bridgeProfile(String id) {
                return find(id).flatMap(challenge -> requests.bridgeProfile(id));
            }

            public boolean respond(String id, String challenge, Map<String, String> fields, Retention retention) {
                return find(id).isPresent() && requests.respond(id, challenge, fields, retention);
            }

            public void urlReady(String id) {
                if (find(id).isPresent()) requests.urlReady(id);
            }

            public boolean cancel(String id) {
                return find(id).isPresent() && requests.cancel(id);
            }

            public boolean reject(String id, String reason) {
                return find(id).isPresent() && requests.reject(id, reason);
            }

            public boolean terminate(String id, boolean expired) {
                return find(id).isPresent() && requests.terminate(id, expired);
            }

            public String terminalReason(String id) {
                return find(id).isPresent() ? requests.terminalReason(id) : "";
            }
        };
    }

    private InteractionProvider selected(String id) {
        return Boolean.TRUE.equals(routes.get(id)) ? alternative : local;
    }

    @Override
    public void prepareInteraction(String id) {
        remote(id);
        selected(id).prepareInteraction(id);
    }

    @Override
    public String userInstruction(String id) {
        return selected(id).userInstruction(id);
    }

    @Override
    public boolean preparesUrl(String id) {
        return selected(id).preparesUrl(id);
    }

    @Override
    public Optional<String> userUrl(String id) {
        return selected(id).userUrl(id);
    }

    @Override
    public Optional<String> userCommand(String id) {
        return selected(id).userCommand(id);
    }
}
