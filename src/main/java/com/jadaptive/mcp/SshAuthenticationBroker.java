package com.jadaptive.mcp;

import com.sshtools.client.SshClient;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.nio.channels.InterruptedByTimeoutException;
import java.util.concurrent.*;

final class SshAuthenticationBroker implements AutoCloseable {
    static final List<String> REVIEW_CHOICES = List.of("allow","block",
            "allow_ssh_account","allow_node","allow_global","block_ssh_account","block_node","block_global");

    interface Interaction {
        List<String> request(String method, List<String> prompts) throws Exception;
        void verifiedHost(String fingerprint);
        default boolean approveAccount(String algorithm, String fingerprint) throws Exception { return false; }
        default boolean approveHostKey(boolean changed, String algorithm, String fingerprint,
                List<String> previous) throws Exception {
            return false;
        }
        default List<String> keyPassphrase(String identity, String prompt) throws Exception {
            return request("passphrase", List.of(prompt));
        }
        void credentialResult(boolean accepted);
        void connection(com.sshtools.common.ssh.SshConnection connection);
    }

    interface Attempt {
        SshClient connect(Interaction interaction) throws Exception;
    }

    interface ConnectionAudit {
        default SshToolAudit.Actor actor() { return null; }
        default void hostKeyDecision(boolean accepted) {}
        default void hostKeyDecision(boolean accepted, String fingerprint) {
            hostKeyDecision(accepted);
        }
        default void connected(SshClient client) {
            succeeded(client);
        }
        default void succeeded(SshClient client) {}
        default void authentication(String method, boolean accepted, String publicKeyFingerprint) {}
        void failed();
    }

    enum InputEnd {
        CANCELLED("shell_input_cancelled"), EXPIRED("shell_input_expired"),
        CONNECTION("connection_interrupted"), PROCESS("process_interrupted"),
        UNKNOWN("shell_input_interrupted"), FAILED("shell_input_failed");

        final String event;
        InputEnd(String event) { this.event = event; }
    }

    interface InputAudit {
        static InputAudit empty() {
            return delivered -> {};
        }

        default void requested() {}
        void received(boolean delivered);
        default void ended(InputEnd end) { received(false); }
    }

    private final ConcurrentMap<String, Request> requests = new ConcurrentHashMap<>();
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
    private final Semaphore slots = new Semaphore(16);
    private final Duration lifetime;
    private boolean closed;
    private final AuthCredentialVault vault;
    private InteractionProvider provider;

    void setInteractionProvider(InteractionProvider provider) {
        this.provider = provider;
    }

    InteractionProvider.Requests providerRequests() {
        return new InteractionProvider.Requests() {
            public InteractionProvider.Requester requester(String id) {
                var request = local(id);
                return request == null ? null : request.requester;
            }
            public java.util.Optional<String> bridgeProfile(String id) {
                var request = local(id);
                if (request == null || request.owner == null || !request.owner.matches("bridge:prf_[0-9a-f]{64}"))
                    return java.util.Optional.empty();
                return java.util.Optional.of(request.owner.substring("bridge:".length()));
            }

            public List<InteractionProvider.Challenge> pending() {
                return requests.values().stream().map(Request::interactiveChallenge)
                        .filter(challenge -> !challenge.fields().isEmpty()).toList();
            }

            public java.util.Optional<InteractionProvider.Challenge> find(String id) {
                return java.util.Optional.ofNullable(local(id)).map(Request::interactiveChallenge);
            }

            public boolean respond(String id, String challenge, Map<String, String> values,
                    InteractionProvider.Retention retention) {
                var request = local(id);
                return request != null && request.answerFields(challenge, values, retention);
            }

            public void urlReady(String id) {
                var request = local(id);
                if (request != null) {
                    synchronized (request) { request.notifyAll(); }
                }
            }

            public boolean cancel(String id) {
                var request = local(id);
                if (request == null) return false;
                request.fail("cancelled");
                return true;
            }

            public boolean reject(String id, String reason) {
                var request = local(id);
                if (request == null) return false;
                request.fail("failed", null, false, InputEnd.FAILED, InteractionProvider.rejectionCode(reason));
                return true;
            }

            public boolean terminate(String id, boolean expired) {
                var request = local(id);
                if (request == null) return false;
                request.fail(expired ? "expired" : "failed");
                return true;
            }

            public String terminalReason(String id) {
                var request = local(id);
                return request == null ? "" : request.terminalReason();
            }
        };
    }
    private static final tools.jackson.databind.ObjectMapper JSON = new tools.jackson.databind.ObjectMapper();
    private final Map<CredentialContext, CachedCredential> credentials = new LinkedHashMap<>();

    record CredentialContext(String host, int port, String username, String fingerprint, String identity) {}
    private record CachedCredential(String id, char[] value) {}

    static Map<String, Object> metadata(String id, CredentialContext context, String retention) {
        return Map.of("id", id, "host", context.host(), "port", context.port(),
                "username", context.username(), "identity", context.identity(), "method",
                context.identity().isEmpty() ? "password" : "passphrase", "retention", retention);
    }

    List<Map<String, Object>> credentials() throws java.io.IOException {
        var entries = new java.util.ArrayList<Map<String, Object>>();
        synchronized (credentials) {
            credentials.forEach((context, cached) -> entries.add(metadata(cached.id(), context, "session")));
            if (vault != null) {
                for (String id : vault.ids()) {
                    var record = vault.read(id);
                    if (record == null) continue;
                    entries.add(metadata(id, new CredentialContext(record.path("host").asText(),
                            record.path("port").asInt(), record.path("username").asText(), "",
                            record.path("identity").asText()), "saved"));
                }
            }
        }
        return entries;
    }

    void removeCredential(String id) throws java.io.IOException {
        synchronized (credentials) {
            credentials.values().removeIf(entry -> {
                if (!entry.id().equals(id)) return false;
                java.util.Arrays.fill(entry.value(), '\0');
                return true;
            });
            if (vault != null && id.length() == 64) vault.remove(id);
        }
    }

    SshAuthenticationBroker(Duration lifetime) {
        this(lifetime, null);
    }

    SshAuthenticationBroker(Duration lifetime, AuthCredentialVault vault) {
        this.lifetime = lifetime;
        this.vault = vault;
    }

    synchronized Request start(HandleRegistry registry, String owner, String host, int port, String username, Attempt attempt)
            throws InterruptedException {
        return start(registry, owner, host, port, username, null, attempt);
    }

    synchronized Request start(HandleRegistry registry, String owner, String host, int port, String username,
            ConnectionAudit audit, Attempt attempt) throws InterruptedException {
        if (closed || requests.size() >= 256 || !slots.tryAcquire()) throw new IllegalStateException("SSH authentication is at capacity");
        var request = new Request(owner, host, port, username, audit, null, "ssh_connect_complete");
        requests.put(request.id, request);
        workers.submit(() -> {
            try {
                request.finish(attempt.connect(request), registry);
            } catch (Exception exception) {
                request.failAttempt(exception);
            } finally {
                slots.release();
            }
        });
        timer.schedule(() -> {
            request.fail("expired");
            retire(request);
        }, lifetime.toMillis(), TimeUnit.MILLISECONDS);
        return request;
    }

    @FunctionalInterface
    interface ShellAttempt {
        Map<String, Object> run(Interaction interaction) throws Exception;
    }

    synchronized Request startShell(String owner, String host, int port, String username,
            String fingerprint, Runnable closeShell, ShellAttempt attempt) {
        return startShellWithResult(owner, host, port, username, fingerprint, closeShell, interaction -> {
            var result = attempt.run(interaction);
            return () -> result;
        });
    }

    @FunctionalInterface
    interface ShellHandleAttempt {
        java.util.function.Supplier<Map<String, Object>> run(Interaction interaction) throws Exception;
    }

    synchronized Request startShellWithResult(String owner, String host, int port, String username,
            String fingerprint, Runnable closeShell, ShellHandleAttempt attempt) {
        return startShellWithResult(owner, host, port, username, fingerprint, closeShell, null, attempt);
    }

    synchronized Request startShellWithResult(String owner, String host, int port, String username,
            String fingerprint, Runnable closeShell, InteractionProvider.Requester requester, ShellHandleAttempt attempt) {
        return startOperation(owner,host,port,username,fingerprint,closeShell,requester,null,attempt);
    }

    synchronized Request startForm(String owner, InteractionProvider.Requester requester, AiForm form) {
        if (owner==null || owner.isBlank() || provider==null) throw new IllegalStateException();
        return startOperation(owner,"",0,"","",null,requester,form,interaction -> {
            String reply=interaction.request("relay-form",List.of(form.title)).getFirst();
            return () -> form.result(reply);
        });
    }

    synchronized Request startManagedSecret(String owner, String host, int port, String username,
            String fingerprint, Runnable abort, InteractionProvider.Requester requester,
            ShellHandleAttempt attempt) {
        return startOperation(owner, host, port, username, fingerprint, abort, requester, null, attempt);
    }

    synchronized Request startManagedSecretInput(String owner, String host, int port, String username,
            String fingerprint, ManagedShellProcess process, InteractionProvider.Requester requester,
            ShellHandleAttempt attempt) {
        if (closed || provider == null || requests.size() >= 256 || !slots.tryAcquire())
            throw new IllegalStateException("Secure interaction unavailable");
        var request = new Request(owner, host, port, username, null, InputAudit.empty(), "ssh_operation_status");
        request.verifiedHost(fingerprint);
        request.requester = requester;
        request.abort = process::cancelInput;
        try {
            process.reserveInput(request);
        } catch (RuntimeException failure) {
            slots.release();
            throw failure;
        }
        requests.put(request.id, request);
        workers.submit(() -> {
            try {
                request.finishShell(attempt.run(request));
            } catch (Exception failure) {
                request.fail("failed");
            } finally {
                slots.release();
            }
        });
        timer.schedule(() -> {
            request.fail("expired");
            retire(request);
        }, lifetime.toMillis(), TimeUnit.MILLISECONDS);
        return request;
    }

    private Request startOperation(String owner,String host,int port,String username,String fingerprint,
            Runnable closeShell,InteractionProvider.Requester requester,AiForm form,ShellHandleAttempt attempt) {
        if (closed || requests.size() >= 256 || !slots.tryAcquire()) {
            throw new IllegalStateException("SSH authentication is at capacity");
        }
        var request = new Request(owner, host, port, username, null, null, "ssh_operation_status");
        request.form=form;
        if(form!=null && lifetime.toSeconds()>300) request.deadline=Instant.now().plusSeconds(300);
        request.verifiedHost(fingerprint);
        request.requester = requester;
        request.abort = closeShell;
        requests.put(request.id, request);
        workers.submit(() -> {
            try {
                request.finishShell(attempt.run(request));
            } catch (Exception failure) {
                request.fail("failed");
            } finally {
                slots.release();
            }
        });
        timer.schedule(() -> {
            request.fail("expired");
            retire(request);
        }, form==null ? lifetime.toMillis() : Math.min(lifetime.toMillis(),300_000), TimeUnit.MILLISECONDS);
        return request;
    }

    synchronized Request startInput(String owner, String host, int port, String username, String fingerprint,
            ShellInput specification, ManagedShellProcess process) {
        return startInput(owner, host, port, username, fingerprint, specification, process,
                InputAudit.empty());
    }

    synchronized Request startInput(String owner, String host, int port, String username, String fingerprint,
            ShellInput specification, ManagedShellProcess process, InputAudit inputAudit) {
        return startInput(owner,host,port,username,fingerprint,specification,process,inputAudit,null);
    }

    synchronized Request startInput(String owner, String host, int port, String username, String fingerprint,
            ShellInput specification, ManagedShellProcess process, InputAudit inputAudit, InteractionProvider.Requester requester) {
        if (closed || provider == null || requests.size() >= 256 || !slots.tryAcquire())
            throw new IllegalStateException("Secure interaction unavailable");
        var request = new Request(owner, host, port, username, null, inputAudit, "shell_process_input_complete");
        request.verifiedHost(fingerprint);
        request.requester = requester;
        request.input = specification.prompt();
        long ttl = Math.min(lifetime.toMillis(), specification.timeoutSeconds() * 1000L);
        request.deadline = Instant.now().plusMillis(ttl);
        try {
            process.reserveInput(request);
        } catch (RuntimeException failure) {
            slots.release();
            throw failure;
        }
        request.abort = process::cancelInput;
        requests.put(request.id, request);
        try {
            inputAudit.requested();
        } catch (RuntimeException ignored) {
            // Keep interaction creation independent from audit reporting.
        }
        workers.submit(() -> {
            try {
                String answer = request.request("shell-input", List.of(specification.label())).getFirst();
                boolean expired;
                synchronized (request) {
                    if (!"processing".equals(request.status) || !Instant.now().isBefore(request.deadline)) {
                        expired = true;
                    } else {
                        expired = false;
                        process.deliver(request, answer, specification.eol());
                        request.status = "delivered";
                        request.abort = null;
                        request.notifyAll();
                    }
                }
                if (expired) request.fail("expired");
                else {
                    try {
                        request.inputAudit.received(true);
                    } catch (RuntimeException ignored) {
                        // Keep completed input delivery independent from audit reporting.
                    }
                }
            } catch (Exception failure) {
                request.fail("failed");
            } finally {
                slots.release();
            }
        });
        timer.schedule(() -> {
            request.fail("expired");
            retire(request);
        }, ttl, TimeUnit.MILLISECONDS);
        return request;
    }

    private void retire(Request request) {
        timer.schedule(() -> {
            synchronized (request) {
                if (request.executing || Instant.now().isBefore(request.retainUntil)) {
                    retire(request);
                    return;
                }
                requests.remove(request.id, request);
            }
        }, 30, TimeUnit.SECONDS);
    }

    Request get(String id, String owner) {
        var request = requests.get(id);
        if (request != null && request.owner.equals(owner)) return request;
        System.getLogger(SshAuthenticationBroker.class.getName()).log(System.Logger.Level.WARNING,
                request == null ? "SSH authentication lookup failed: request not present"
                        : "SSH authentication lookup failed: MCP session mismatch");
        return null;
    }

    Request local(String id) {
        return requests.get(id);
    }

    @Override
    public void close() {
        List<Request> active;
        synchronized (this) {
            if (closed) return;
            closed = true;
            active = List.copyOf(requests.values());
            requests.clear();
        }
        active.forEach(request -> request.interrupted(InputEnd.UNKNOWN));
        synchronized (credentials) {
            credentials.values().forEach(entry -> java.util.Arrays.fill(entry.value(), '\0'));
            credentials.clear();
        }
        workers.shutdownNow();
        timer.shutdownNow();
    }

    final class Request implements Interaction {
        final String id = UUID.randomUUID().toString();
        final String owner;
        private Runnable abort;
        private Map<String, Object> shellResult;
        private boolean executing;
        private Instant retainUntil = Instant.MIN;
        private final String host;
        private final int port;
        private final String username;
        private InteractionProvider.InputPrompt input;
        private InteractionProvider.Requester requester;
        private Instant deadline = Instant.now().plus(lifetime);
        private String status = "processing";
        private String failureReason = "";
        private boolean relayRejected;
        private String fingerprint = "";
        private String presentedFingerprint = "";
        private String method = "";
        private String challenge = "";
        private int rounds;
        private List<String> prompts = List.of();
        private CompletableFuture<List<String>> response;
        private SshClient client;
        private com.sshtools.common.ssh.SshConnection transport;
        private boolean transportEstablished;
        private String handle;
        private char[] rememberCandidate;
        private boolean saveCandidate;
        private boolean saveFailed;
        private String reusedCredential;
        private CredentialContext pendingCredential;
        private CredentialContext candidateContext;
        private boolean passwordRequested;
        private ConnectionAudit connectionAudit;
        private final InputAudit inputAudit;
        private boolean hostKeyRejected;
        private final String trace = trace(id);

        private CredentialContext credentialContext() {
            return new CredentialContext(host, port, username, fingerprint, "");
        }

        // Bind the operation at creation. Prompts can change or disappear while the request runs.
        private AiForm form;
        final String pollTool;

        Request(String owner, String host, int port, String username, ConnectionAudit connectionAudit,
                InputAudit inputAudit, String pollTool) {
            this.pollTool = pollTool;
            this.owner = owner;
            this.host = host;
            this.port = port;
            this.username = username;
            this.connectionAudit = connectionAudit;
            this.inputAudit = inputAudit;
        }

        @Override
        public synchronized void verifiedHost(String fingerprint) {
            this.fingerprint = fingerprint;
        }

        @Override
        public synchronized void credentialResult(boolean accepted) {
            if (!accepted) {
                clearCandidate();
                if (reusedCredential != null && reusedCredential.length() != 64) {
                    try { removeCredential(reusedCredential); } catch (java.io.IOException ignored) {}
                }
            }
            reusedCredential = null;
        }

        @Override
        public void connection(com.sshtools.common.ssh.SshConnection connection) {
            boolean inactive;
            synchronized (this) {
                transport = connection;
                transportEstablished = true;
                inactive = !"processing".equals(status) && !awaiting();
            }
            if (inactive && connection != null) connection.disconnect("Authentication request is inactive");
        }

        @Override
        public boolean approveAccount(String algorithm, String fingerprint) throws Exception {
            synchronized (this) { presentedFingerprint = fingerprint; }
            try {
                return "trust".equals(request("host-key-account", List.of(
                        "Verify the " + algorithm + " fingerprint independently. Approval saves this SSH account "
                        + "and host key on the node for future connections, including AI requests.")).getFirst());
            } finally {
                synchronized (this) { presentedFingerprint = ""; }
            }
        }

        @Override
        public boolean approveHostKey(boolean changed, String algorithm, String fingerprint,
                List<String> previous) throws Exception {
            synchronized (this) {
                presentedFingerprint = fingerprint;
            }
            try {
                String method = changed ? "host-key-changed" : "host-key-new";
                String description = changed ? "Changed SSH host key" : "New SSH host key";
                String oldKeys = previous.isEmpty() ? "" : ". Previously trusted: " + String.join(", ", previous);
                String label = description + " (" + algorithm + "). Verify the fingerprint independently. Type "
                        + (changed ? "replace to replace the saved key" : "trust to save the key") + " or reject to stop" + oldKeys;
                return (changed ? "replace" : "trust").equals(request(method, List.of(label)).getFirst());
            } finally {
                synchronized (this) {
                    presentedFingerprint = "";
                }
            }
        }

        @Override
        public List<String> request(String method, List<String> prompts) throws Exception {
            return request(method, prompts, null);
        }

        @Override
        public List<String> keyPassphrase(String identity, String prompt) throws Exception {
            return request("passphrase", List.of(prompt), identity);
        }

        private List<String> request(String method, List<String> prompts, String identity) throws Exception {
            CompletableFuture<List<String>> answer;
            synchronized (this) {
                if (!"processing".equals(status) || rounds >= 8 || prompts.size() > 8
                        || (form==null && fingerprint.isBlank() && !isHostKeyMethod(method))
                        || ("relay-form".equals(method) != (form!=null))
                        || (form!=null && !provider.supportsForms(id))) {
                    throw new IllegalStateException("Authentication challenge cannot be accepted");
                }
                if (method.equals("password")) {
                    if (passwordRequested) throw new IllegalStateException("Password was already requested");
                    passwordRequested = true;
                }
                pendingCredential = method.equals("password") ? credentialContext() :
                        identity == null ? null : new CredentialContext("", 0, "", "", identity);
                if (pendingCredential != null) {
                    synchronized (credentials) {
                        var cached = credentials.get(pendingCredential);
                        if (cached != null) {
                            reusedCredential = cached.id();
                            return List.of(new String(cached.value()));
                        }
                        if (vault != null) {
                            String id = vaultId(pendingCredential);
                            var stored = vault.read(id);
                            if (stored != null && stored.path("secret").isTextual()) {
                                reusedCredential = id;
                                return List.of(stored.path("secret").asText());
                            }
                        }
                    }
                }
                this.method = method;
                boolean review = method.startsWith("ci-");
                if (review && (provider == null || !provider.secureReview(id))) throw new IllegalStateException();
                this.prompts = (review || method.equals(IniCommandGate.APPROVAL) || isHostKeyMethod(method)
                        || method.startsWith("managed-secret-")) ? List.copyOf(prompts)
                        : prompts.stream().map(SshAuthenticationBroker::safePrompt).toList();
                if (provider != null) provider.prepareInteraction(id);
                challenge = LocalAccessStore.randomToken();
                response = answer = new CompletableFuture<>();
                status = rounds++ == 0 ? "pending" : "additional_interaction_required";
                notifyAll();
            }
            try {
                return answer.get();
            } finally {
                synchronized (this) {
                    response = null;
                    this.prompts = List.of();
                    challenge = "";
                }
            }
        }

        synchronized boolean awaiting() {
            return "pending".equals(status) || "additional_interaction_required".equals(status);
        }

        boolean answer(String challenge, List<String> values) {
            return answer(challenge, values, false);
        }

        boolean answer(String challenge, List<String> values, boolean remember) {
            return answer(challenge, values, remember, false);
        }

        boolean answer(String challenge, List<String> values, boolean remember, boolean save) {
            CompletableFuture<List<String>> answer;
            ConnectionAudit hostKeyAudit = null;
            boolean hostKeyAccepted = false;
            String hostKeyFingerprint = "";
            boolean completed;
            synchronized (this) {
                if (!awaiting() || !this.challenge.equals(challenge) || values.size() != prompts.size()
                        || (save && (vault == null || pendingCredential == null))) return false;
                if (method.startsWith("ci-") && (remember || save || values.size()!=1 ||
                        !(switch (method) {
                            case "ci-review" -> REVIEW_CHOICES;
                            default -> List.of();
                        }).contains(values.getFirst()))) return false;
                var choices = hostKeyChoices(method);
                if (!choices.isEmpty() && !choices.contains(values.getFirst())) return false;
                if (IniCommandGate.APPROVAL.equals(method)
                        && !IniCommandGate.ACTIONS.contains(values.getFirst())) return false;
                if ((remember || save) && pendingCredential != null) {
                    clearCandidate();
                    rememberCandidate = values.getFirst().toCharArray();
                    candidateContext = pendingCredential;
                    saveCandidate = save;
                }
                answer = response;
                if (!choices.isEmpty()) {
                    hostKeyAudit = "host-key-account".equals(method) ? null : connectionAudit;
                    hostKeyAccepted = !"reject".equals(values.getFirst());
                    hostKeyFingerprint = presentedFingerprint;
                    hostKeyRejected = !hostKeyAccepted;
                }
                if ((IniCommandGate.APPROVAL.equals(method) || "managed-secret-use".equals(method))
                        && "reject".equals(values.getFirst()))
                    failureReason = "rejected";
                status = "processing";
                if (hostKeyAudit != null) {
                    try {
                        hostKeyAudit.hostKeyDecision(hostKeyAccepted, hostKeyFingerprint);
                    } catch (RuntimeException ignored) {
                        // Keep host-key interaction independent from audit reporting.
                    }
                }
                completed = answer != null && answer.complete(List.copyOf(values));
            }
            return completed;
        }

        synchronized InteractionProvider.Challenge interactiveChallenge() {
            var fields = new java.util.ArrayList<InteractionProvider.Field>();
            if (awaiting()) {
                for (int i = 0; i < prompts.size(); i++) {
                    fields.add(new InteractionProvider.Field("field-" + i, prompts.get(i), !isHostKeyMethod(method) && !IniCommandGate.APPROVAL.equals(method)));
                }
            }
            var retention = new java.util.ArrayList<InteractionProvider.Retention>();
            retention.add(InteractionProvider.Retention.ONCE);
            if (awaiting() && pendingCredential != null) {
                retention.add(InteractionProvider.Retention.SESSION);
                if (vault != null) retention.add(InteractionProvider.Retention.SAVED);
            }
            return new InteractionProvider.Challenge(id, challenge, (awaiting() && rounds == 1 ? "authentication_required" : status),
                    method, host, port, username, isHostKeyMethod(method) ? presentedFingerprint : fingerprint,
                    deadline, fields, retention, saveFailed, input, form==null ? null : form.wizard);
        }

        boolean answerFields(String challenge, Map<String, String> values,
                InteractionProvider.Retention retention) {
            var form = interactiveChallenge();
            if (form.fields().size() != values.size() || !form.retentionOptions().contains(retention)) return false;
            var ordered = new java.util.ArrayList<String>();
            for (var field : form.fields()) {
                String value = values.get(field.id());
                if (value == null) return false;
                ordered.add(value);
            }
            return answer(challenge, ordered, retention == InteractionProvider.Retention.SESSION,
                    retention == InteractionProvider.Retention.SAVED);
        }

        synchronized Map<String, Object> details() {
            var values = new LinkedHashMap<>(publicStatus());
            values.put("prompts", prompts);
            values.put("challenge", challenge);
            values.put("canSave", vault != null && pendingCredential != null);
            values.put("saveFailed", saveFailed);
            values.put("hostFingerprint", fingerprint);
            return values;
        }

        synchronized Map<String, Object> publicStatus() {
            var values = new LinkedHashMap<String, Object>();
            values.put("status", awaiting() ? (rounds == 1 ? "authentication_required" : status) : status);
            if (input != null) values.put("delivered", "delivered".equals(status));
            if (Set.of("failed", "cancelled", "expired").contains(status)) {
                values.put("failureReason", failureReason);
            }
            values.put("requestId", id);
            if (form==null) {
                values.put("host", host);
                values.put("port", port);
                values.put("username", username);
                values.put("authenticationMethod", method);
            }
            long expiresIn = Math.max(0, Duration.between(Instant.now(), deadline).toSeconds());
            if (!executing) values.put("expiresIn", expiresIn);
            if ((awaiting() || "processing".equals(status)) && (executing || expiresIn > 0)) {
                values.put("pollAfterSeconds", 3);
            }
            if (awaiting()) {
                if (provider != null) {
                    if (provider.preparesUrl(id) && provider.userUrl(id).isEmpty()) {
                        values.put("status", "processing");
                        values.put("instructions", "Approval link pending. Poll " + pollTool + " automatically after pollAfterSeconds for the link. No user action is available yet.");
                        return values;
                    }
                    String instruction = provider.userInstruction(id);
                    values.put("instructions", instruction);
                    var url = provider.userUrl(id);
                    if (url.isPresent()) {
                        values.put("authenticationUrl", url.get());
                    } else {
                        provider.userCommand(id).ifPresent(command -> values.put("command", command));
                    }
                }
                values.put("message", "Show the user the approval link or instructions immediately. Only the user can approve. "
                        + "Poll " + pollTool + " automatically at pollAfterSeconds intervals without waiting for a chat reply. "
                        + "Stop on expiry, cancellation, failure or unavailable request. The poll returns the final result.");
                if (form!=null) values.put("message","Show the form link or instructions now. Poll ssh_operation_status with operationId until terminal. Never ask for secrets.");
                if (input != null) values.put("message", "Show the secure input link. Never request input in chat. Poll " + pollTool + " until completed or terminal failure, then check shell_process_status.");
            } else if ("processing".equals(status)) {
                values.put("message", "The SSH operation is still running. Poll " + pollTool + " automatically after pollAfterSeconds while pending.");
            }
            return values;
        }

        // The provider retains its internal challenge vocabulary. MCP exposes one
        // operation envelope and never passes credentials or callbacks to callers.
        synchronized Map<String, Object> snapshot() {
            var result = publicStatus();
            result.put("operationId", result.remove("requestId"));
            result.put("pollTool", pollTool);
            if (result.containsKey("authenticationUrl"))
                result.put("interactionUrl", result.remove("authenticationUrl"));
            if (awaiting() && !"processing".equals(result.get("status"))) {
                result.put("status", form!=null || input != null ? "awaiting_input" :
                        pollTool.equals("ssh_operation_status") ? "pending_approval" : "interaction_required");
            } else if ("authenticated".equals(status) || "delivered".equals(status)) {
                result.put("status", "completed");
                if (handle != null) result.put("sshHandle", handle);
                if (shellResult != null) {
                    if (Boolean.TRUE.equals(shellResult.get("commandFailed"))) result.put("status", "failed");
                    result.put("result", shellResult.getOrDefault("commandResult", shellResult));
                }
            } else if ("rejected".equals(failureReason) || relayRejected) {
                result.put("status", "rejected");
            }
            return result;
        }

        Map<String, Object> initialSnapshot() throws InterruptedException {
            initial();
            return snapshot();
        }

        synchronized Map<String, Object> initial() throws InterruptedException {
            long remaining = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while ("processing".equals(status) && System.nanoTime() < remaining) {
                TimeUnit.NANOSECONDS.timedWait(this, Math.max(1, remaining - System.nanoTime()));
            }
            // Release the monitor so the relay can inspect the challenge and publish its link.
            long linkDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (awaiting() && provider != null && provider.preparesUrl(id)
                    && provider.userUrl(id).isEmpty()) {
                long left = linkDeadline - System.nanoTime();
                if (left <= 0) {
                    System.getLogger(SshAuthenticationBroker.class.getName()).log(System.Logger.Level.WARNING,
                            "SSH approval URL still pending after five seconds");
                    break;
                }
                TimeUnit.NANOSECONDS.timedWait(this, left);
            }
            return publicStatus();
        }

        // Claim execution once on the worker. No polling path has access to this callback.
        void finishShell(java.util.function.Supplier<Map<String, Object>> operation) {
            synchronized (this) {
                if (!"processing".equals(status)) return;
                if (!Instant.now().isBefore(deadline)) {
                    fail("expired");
                    return;
                }
                executing = true;
            }
            Map<String, Object> result;
            try {
                result = java.util.Objects.requireNonNull(operation.get());
            } catch (RuntimeException failure) {
                synchronized (this) { executing = false; }
                throw failure;
            }
            synchronized (this) {
                shellResult = result;
                retainUntil = Instant.now().plusSeconds(30);
                executing = false;
                abort = null;
                status = "authenticated";
                notifyAll();
            }
        }

        void finish(SshClient connected, HandleRegistry registry) {
            boolean reject;
            synchronized (this) {
                reject = !"processing".equals(status) || !connected.isAuthenticated();
                if (!reject) {
                    if (rememberCandidate != null) {
                        synchronized (credentials) {
                            if (saveCandidate) {
                                try {
                                    var record = JSON.valueToTree(metadata("", candidateContext, "saved"));
                                    ((tools.jackson.databind.node.ObjectNode) record).put("secret", new String(rememberCandidate));
                                    vault.save(vaultId(candidateContext), record);
                                } catch (java.io.IOException | RuntimeException exception) {
                                    saveFailed = true;
                                }
                            } else if (credentials.size() < 64 || credentials.containsKey(candidateContext)) {
                                var old = credentials.put(candidateContext, new CachedCredential(UUID.randomUUID().toString(), rememberCandidate));
                                if (old != null) java.util.Arrays.fill(old.value(), '\0');
                                rememberCandidate = null;
                            }
                        }
                        clearCandidate();
                    }
                    client = connected;
                    handle = registry.registerSsh(connected, owner);
                    client = null;
                    connectionAudit = null;
                    transport = null;
                    status = "authenticated";
                    notifyAll();
                }
            }
            if (reject) {
                closeClient(connected);
                failAttempt(null);
            }
        }

        void fail(String state) {
            fail(state, null, false, switch (state) {
                case "expired" -> InputEnd.EXPIRED;
                case "cancelled" -> InputEnd.CANCELLED;
                default -> InputEnd.FAILED;
            });
        }

        void interrupted(InputEnd reason) {
            fail("cancelled", null, false, reason);
        }

        void failAttempt(Throwable failure) {
            fail("failed", failure, true, InputEnd.FAILED);
        }

        private void fail(String state, Throwable failure, boolean sshAttempt, InputEnd end) {
            fail(state, failure, sshAttempt, end, null);
        }

        private void fail(String state, Throwable failure, boolean sshAttempt, InputEnd end, String rejection) {
            CompletableFuture<List<String>> responseToCancel;
            Runnable abortAction;
            SshClient clientToClose;
            com.sshtools.common.ssh.SshConnection transportToClose;
            ConnectionAudit failedAudit;
            InputAudit failedInputAudit = null;
            String reason;
            String failureTrace;
            synchronized (this) {
                if (executing || handle != null || shellResult != null
                        || !"processing".equals(status) && !"authenticated".equals(status) && !awaiting()) return;
                status = state;
                relayRejected = rejection != null;
                failureReason = reason = relayRejected ? rejection : "rejected".equals(failureReason) ? "rejected" : sshAttempt ? reasonFor(failure) : state.equals("cancelled")
                        ? "cancelled" : state.equals("expired") ? "expired" : "failed";
                failureTrace = trace;

                clearCandidate();
                responseToCancel = response;
                abortAction = abort;
                abort = null;
                transportToClose = transport;
                clientToClose = client;
                client = null;
                failedAudit = connectionAudit;
                connectionAudit = null;
                if (inputAudit != null && input != null) {
                    failedInputAudit = inputAudit;
                }
                notifyAll();
            }
            System.getLogger(SshAuthenticationBroker.class.getName()).log(System.Logger.Level.WARNING,
                    "SSH authentication terminal trace=" + failureTrace + " reason=" + reason);
            if (responseToCancel != null) responseToCancel.cancel(true);
            if (abortAction != null) abortAction.run();
            if (transportToClose != null && transportToClose.isConnected()) {
                transportToClose.disconnect("Authentication request ended");
            }
            closeClient(clientToClose);
            if (failedAudit != null) {
                try {
                    failedAudit.failed();
                } catch (RuntimeException ignored) {
                    // Keep authentication cleanup independent from audit reporting.
                }
            }
            if (failedInputAudit != null) {
                try {
                    failedInputAudit.ended(end);
                } catch (RuntimeException ignored) {
                    // Keep interaction cleanup independent from audit reporting.
                }
            }
        }

        synchronized String terminalReason() {
            return failureReason;
        }

        private String reasonFor(Throwable failure) {
            if (hostKeyRejected) return "rejected";
            if (isTimeout(failure)) return "connection_timeout";
            return transportEstablished ? "authentication_failed" : "connection_failed";
        }

        private void clearCandidate() {
            if (rememberCandidate != null) java.util.Arrays.fill(rememberCandidate, '\0');
            rememberCandidate = null;
        }
    }

    private String vaultId(CredentialContext context) {
        return vault.id(vaultContext(context));
    }

    static String vaultContext(CredentialContext context) {
        return JSON.writeValueAsString(List.of(context.host(), context.port(), context.username(),
                context.fingerprint(), context.identity()));
    }

    private static boolean isHostKeyMethod(String method) {
        return !hostKeyChoices(method).isEmpty();
    }

    static List<String> hostKeyChoices(String method) {
        return switch (method) {
            case "host-key-new", "host-key-account" -> List.of("trust", "reject");
            case "host-key-changed" -> List.of("replace", "reject");
            default -> List.of();
        };
    }

    private static String safePrompt(String prompt) {
        String safe = prompt.replaceAll("[\\p{Cntrl}\\p{Cf}]", " ");
        return safe.substring(0, Math.min(safe.length(), 256));
    }

    static String trace(String requestId) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(requestId.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest, 0, 8);
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }

    private static boolean isTimeout(Throwable failure) {
        for (int depth = 0; failure != null && depth < 32; depth++, failure = failure.getCause()) {
            if (failure instanceof TimeoutException || failure instanceof SocketTimeoutException
                    || failure instanceof HttpTimeoutException || failure instanceof InterruptedByTimeoutException) {
                return true;
            }
        }
        return false;
    }

    private static void closeClient(SshClient client) {
        if (client != null) {
            try { client.close(); } catch (java.io.IOException ignored) {}
        }
    }
}
