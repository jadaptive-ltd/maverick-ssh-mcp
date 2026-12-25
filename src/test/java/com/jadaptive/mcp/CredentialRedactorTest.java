package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class CredentialRedactorTest {
    @Test void masksOnlyValuesAndKeepsProse() {
        assertEquals("DB_PASSWORD=[redacted]", CredentialRedactor.redact("DB_PASS\033[32mWORD=hidden\033[0m"));
        String why = "Reading .env may expose credentials, passwords and API keys.";
        assertEquals(why, CredentialRedactor.redact(why));
        assertEquals("USER=demo\r\nDB_PASSWORD=[redacted]\nHOST=local",
                CredentialRedactor.redact("USER=demo\r\nDB_PASSWORD='test with spaces'\nHOST=local"));
        assertEquals("https://user:[redacted]@host/path?token=[redacted]",
                CredentialRedactor.redact("https://user:fixture@host/path?token=hidden"));
        assertEquals("{\"client_secret\":[redacted],\"port\":22}",
                CredentialRedactor.redact("{\"client_secret\":\"fake value\",\"port\":22}"));
    }

    @Test void detectsProviderFormatsAndPreservesExclusions() {
        String fixture = "ghp_" + "abcdefghijklmnopqr0123456789ABCDEFGH";
        assertEquals("found [redacted] here", CredentialRedactor.redact("found " + fixture + " here"));
        assertEquals("AKIAIOSFODNN7EXAMPLE", CredentialRedactor.redact("AKIAIOSFODNN7EXAMPLE"));
        assertEquals("[redacted]", CredentialRedactor.redact("glpat-" + "1234567890abcde".repeat(3)));
    }

    @Test void handlesEverySplitIncludingKeysAndHeaderPrompts() {
        for (String line : new String[]{"Password: fixture", "Authorization: Bearer fixture",
                "DB_PASSWORD=fixture", "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n-----END OPENSSH PRIVATE KEY-----",
                "-----BEGIN PRIVATE KEY-----\nfixture"}) {
            for (int i = 0; i <= line.length(); i++) {
                var visible = new StringBuilder();
                var stream = new CredentialRedactor.Stream(visible::append);
                stream.accept(line.substring(0, i));
                stream.accept(line.substring(i));
                stream.finish();
                assertFalse(visible.toString().contains("fixture"));
                assertTrue(visible.toString().contains("[redacted]"));
            }
        }
    }

    @Test void boundsPartialLinesAndRecoversAfterNewline() {
        assertEquals("[redacted]\nOK", CredentialRedactor.redact("PASSWORD=" + "f".repeat(100000) + "\nOK"));
    }
}
