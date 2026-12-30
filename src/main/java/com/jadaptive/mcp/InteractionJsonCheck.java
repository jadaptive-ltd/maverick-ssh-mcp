package com.jadaptive.mcp;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

final class InteractionJsonCheck {
    private InteractionJsonCheck() {}

    static void run() {
        var mapper = new ObjectMapper();
        var form=new AiForm(Map.of("title","Example","wizard",Map.of("schema","secure-relay/form/1",
                "pages",List.of(Map.of("id","subject","title","Subject",
                "fields",List.of(Map.of("id","cn","label","Common name","type","text")),
                "actions",List.of(Map.of("id","finish","label","Finish","type","submit")))))));
        require(form.result("""
                {"action":"finish","values":{"cn":"example.org"}}
                """).get("values").equals(Map.of("cn","example.org")),"AI form reply");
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

        Map<String, Object> arguments = mapper.readValue("""
                {
                  "displayFields": [
                    {"type": "text", "value": "First"},
                    {"type": "text", "value": "Second"},
                    {"type": "link", "label": "Open", "url": "https://example.invalid/open"}
                  ]
                }
                """, new TypeReference<>() {});
        var displayPrompt = ShellInput.parse(arguments, "printf fixture", null).prompt();
        var displayChallenge = new InteractionProvider.Challenge("request-2", "challenge-2", "pending",
                "password", "ssh.example.invalid", 2222, "fixture", "SHA256:fixture",
                Instant.parse("2030-01-01T00:00:00Z"),
                List.of(new InteractionProvider.Field("password", "Password", true)),
                List.of(InteractionProvider.Retention.ONCE), false, displayPrompt);
        var displayJson = mapper.readTree(mapper.writeValueAsString(
                LocalInteractionProvider.form(displayChallenge)));
        require(displayJson.at("/input/description").asText().equals("First\nSecond")
                && displayJson.at("/input/links/0/label").asText().equals("Open")
                && displayJson.at("/input/links/0/url").asText().equals("https://example.invalid/open"),
                "display fields");
    }

    private static void require(boolean passed, String section) {
        if (!passed) throw new IllegalStateException("Interaction JSON check failed at " + section);
    }
}
