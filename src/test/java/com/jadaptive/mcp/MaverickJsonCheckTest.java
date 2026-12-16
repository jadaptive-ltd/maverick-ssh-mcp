package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class MaverickJsonCheckTest {
    @Test
    void exercisesProductionJsonCheck() throws Exception {
        MaverickJsonCheck.run();
    }

    @Test
    void jsonRecordsHaveNativeMetadata() throws Exception {
        var records = List.of(InteractionProvider.InputPrompt.class, InteractionProvider.Link.class);
        try (var input = getClass().getResourceAsStream(
                "/META-INF/native-image/com.jadaptive/maverick-mcp/reachability-metadata.json")) {
            assertNotNull(input);
            var metadata = new ObjectMapper().readTree(input).path("reflection");
            for (var record : records) {
                boolean registered = false;
                for (var entry : metadata) {
                    if (record.getName().equals(entry.path("type").asText())) {
                        registered = entry.path("allDeclaredMethods").asBoolean()
                                && entry.path("allDeclaredFields").asBoolean()
                                && entry.path("allDeclaredConstructors").asBoolean();
                        break;
                    }
                }
                assertTrue(registered, record.getName());
            }
        }
    }

    @Test
    void jsonCallersAreListedInNativeCoverage() throws Exception {
        var inventory = java.nio.file.Files.readString(java.nio.file.Path.of("JSON_TEST_COVERAGE.md"));
        var binding = java.util.regex.Pattern.compile(
                "\\.(readTree|readValue|writeValue(?:AsString|AsBytes)?|treeToValue|valueToTree|convertValue)\\s*\\(");
        try (var paths = java.nio.file.Files.walk(java.nio.file.Path.of("src/main/java"))) {
            for (var file : paths.filter(path -> path.toString().endsWith(".java")).toList()) {
                String name = file.getFileName().toString().replace(".java", "");
                if (name.endsWith("Check") || !binding.matcher(java.nio.file.Files.readString(file)).find()) continue;
                assertTrue(inventory.contains("`" + name + "`") || inventory.contains("`" + name + "."),
                        "Add an executable JSON test and document the production path for " + name);
            }
        }
    }
}
