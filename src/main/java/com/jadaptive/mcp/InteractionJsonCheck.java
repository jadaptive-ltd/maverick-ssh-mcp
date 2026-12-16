package com.jadaptive.mcp;

import java.time.Instant;
import java.util.List;
import tools.jackson.databind.ObjectMapper;

final class InteractionJsonCheck {
    private InteractionJsonCheck() {}

    static void run() {
        var mapper = new ObjectMapper();
        var prompt = new InteractionProvider.InputPrompt("Enter command", null,
                "printf fixture", "LF", List.of(new InteractionProvider.Link("Help", "https://example.invalid/help")));
        var challenge = new InteractionProvider.Challenge("request-1", "challenge-1", "pending",
                "password", "ssh.example.invalid", 2222, "fixture", "SHA256:fixture",
                Instant.parse("2030-01-01T00:00:00Z"),
                List.of(new InteractionProvider.Field("password", "Password", true),
                        new InteractionProvider.Field("otp", "OTP", false)),
                List.of(InteractionProvider.Retention.ONCE, InteractionProvider.Retention.SAVED),
                false, prompt);
        var json = mapper.readTree(mapper.writeValueAsString(
                LocalInteractionProvider.form(challenge)));
        require("request-1".equals(json.path("requestId").asText())
                && json.at("/input/description").isNull()
                && json.at("/input/links/0/label").asText().equals("Help")
                && json.at("/fields/0/masked").asBoolean()
                && json.at("/retentionOptions/1").asText().equals("SAVED"), "interaction shape");
    }

    private static void require(boolean passed, String section) {
        if (!passed) throw new IllegalStateException("Interaction JSON check failed at " + section);
    }
}
