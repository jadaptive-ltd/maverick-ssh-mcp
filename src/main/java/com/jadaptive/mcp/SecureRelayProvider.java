// SPDX-License-Identifier: Apache-2.0
package com.jadaptive.mcp;

import com.jadaptive.relay.RelaySource;
import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.*;

/** Dedicated single-user process only. No automatic fallback or persistence of answers. */
final class SecureRelayProvider implements InteractionProvider {
    private final RelaySource source;
    private final RelaySource.Channel channel;

    SecureRelayProvider(RelaySource source, RelaySource.Channel channel) {
        this.source = source;
        this.channel = channel;
    }

    public boolean supportsForms(String id) { return channel.grant()!=RelaySource.Grant.approval; }
    public String name() { return "secure-relay-v2"; }
    public String userInstruction(String id) { return "Respond on the paired Secure Relay device."; }

    public AutoCloseable start(Requests requests) throws IOException {
        try {
            var worker = Executors.newSingleThreadScheduledExecutor();
            worker.scheduleWithFixedDelay(() -> {
                for (var c : requests.pending()) {
                    if (Thread.currentThread().isInterrupted()) break;
                    try { handle(source,channel,requests,c); }
                    catch (Exception failure) {
                        if (current(requests,c)) requests.cancel(c.requestId());
                        if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
                    }
                }
            },0,1,TimeUnit.SECONDS);
            return () -> worker.shutdownNow();
        } catch (Exception e) {
            throw new IOException("Cannot open paired source state",e);
        }
    }
    static boolean current(Requests requests,Challenge c) {
        return Instant.now().isBefore(c.expiresAt()) && requests.find(c.requestId())
            .filter(x -> c.challengeId().equals(x.challengeId())).isPresent();
    }
    static void handle(RelaySource source,RelaySource.Channel channel,Requests requests,Challenge c)
            throws Exception {
        if (!current(requests,c)) return;
        boolean hostKey = !SshAuthenticationBroker.hostKeyChoices(c.method()).isEmpty();
        if (!c.retentionOptions().contains(Retention.ONCE) || (c.input()!=null && !c.input().links().isEmpty())) {
            requests.cancel(c.requestId());
            return;
        }
        if (hostKey && (c.fields().size()!=1 || c.fields().getFirst().masked()
                || c.hostFingerprint()==null || c.hostFingerprint().isBlank())) {
            requests.cancel(c.requestId());
            return;
        }
        boolean approval = hostKey || IniCommandGate.APPROVAL.equals(c.method()) && c.fields().size()==2;
        boolean input = !hostKey && !IniCommandGate.APPROVAL.equals(c.method()) && c.fields().size()==1 && c.fields().get(0).masked() &&
            (c.input()==null || c.input().links().isEmpty());
        if (!approval && !input) {
            requests.cancel(c.requestId());
            return;
        }
        String context = c.wizard()==null ? describe(c)
                : "Answers are sent to the AI. Do not enter passwords, keys or other secrets.\n"+c.fields().getFirst().label();
        if (c.input()!=null) context+="\n"+c.input().title()+"\n"+c.input().description()+"\n"+c.input().command();
        var request = c.wizard()!=null ? source.form(channel,context,c.wizard(),c.expiresAt().toEpochMilli())
                : source.request(channel,approval ? RelaySource.Grant.approval : RelaySource.Grant.input,
                context+(approval && !hostKey ? "\nAllow once only?" : ""),c.expiresAt().toEpochMilli());
        boolean received = false;
        try {
            while (current(requests,c)) {
                Thread.sleep(2000);
                var result = source.result(request);
                if (result.isEmpty()) continue;
                received = true;
                if (!current(requests,c)) return;
                var answer = result.get();
                if (answer.cancelled()) {
                    requests.cancel(c.requestId());
                    return;
                }
                var values = hostKey ? hostAnswer(c,answer.approved()) : approval
                    ? Map.of(c.fields().get(0).id(),answer.approved() ? "once" : "reject",
                             c.fields().get(1).id(),"")
                    : Map.of(c.fields().get(0).id(),c.wizard()==null ? answer.input() : McpToolsetHelpers.asJson(answer.form()));
                if (!requests.respond(c.requestId(),c.challengeId(),values,Retention.ONCE) && current(requests,c))
                    requests.cancel(c.requestId());
                return;
            }
        } finally {
            if (!received) source.cancel(request);
        }
    }

    static Map<String,String> hostAnswer(Challenge c, boolean yes) {
        var choices = SshAuthenticationBroker.hostKeyChoices(c.method());
        if (choices.isEmpty()) throw new IllegalArgumentException("Unknown host key decision");
        return Map.of(c.fields().getFirst().id(), yes ? choices.getFirst() : "reject");
    }

    static String describe(Challenge c) {
        String where = c.username()+"@"+c.host()+":"+c.port();
        String label = c.fields().getFirst().label();
        if (SshAuthenticationBroker.hostKeyChoices(c.method()).isEmpty())
            return c.method()+" for "+where+"\n"+label;
        boolean changed = "host-key-changed".equals(c.method());
        return (changed ? "WARNING: SSH HOST KEY CHANGED" : "NEW SSH HOST KEY")
                +"\n"+where+"\nPresented fingerprint: "+c.hostFingerprint()+"\n"
                +label.replaceFirst(" Type .*? or reject to stop", "")
                +"\n"+(changed ? "Approve to REPLACE the saved key permanently."
                               : "Approve to TRUST and save this key permanently.")
                +" Deny to disconnect.";
    }
}
