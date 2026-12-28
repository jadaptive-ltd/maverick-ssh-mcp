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
        assertEquals("[redacted]",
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

    @Test void masksEntireConnectionsWithoutRelyingOnASecretVariableName() {
        for (String uri : new String[]{
                "mongodb+srv://demo:exampleValue@cluster.example/test?retryWrites=true",
                "mongodb://first:27017,second:27017/db?replicaSet=demo",
                "postgresql+asyncpg://user:example%40pass@[::1]:5432/demo",
                "jdbc:sqlserver://server;databaseName=db;user=fixture;password=example",
                "jdbc:oracle:thin:fixture/example@host:1521:test", "redis://cache:6379/0",
                "amqps://demo:example@broker/vhost", "https://demo:example@host/path?debug=true",
                "r2dbc:postgresql://localhost:5432/db", "MYSQL://internal:3306/db",
                "host=localhost port=5432 dbname=demo user=fixture password=example",
                "Server=host;Database=example;User Id=demo;Password=example"}) {
            assertEquals("VALUE=[redacted]\nOK", CredentialRedactor.redact("VALUE=" + uri + "\nOK"));
            for (int split = 1; split < uri.length(); split++) {
                var visible = new StringBuilder();
                var stream = new CredentialRedactor.Stream(visible::append);
                stream.accept(uri.substring(0, split));
                assertEquals("", visible.toString(), "split " + split);
                stream.accept(uri.substring(split));
                stream.finish();
                assertEquals("[redacted]", visible.toString(), "split " + split);
            }
        }
    }

    @Test void preservesOrdinaryLinksAndAdjacentOutput() {
        String uri = "mongodb+srv://demo:example@cluster.example/test?retryWrites=true";
        assertEquals("MONGO_URI=[redacted]", CredentialRedactor.redact("MONGO_URI=" + uri));
        assertEquals("db '[redacted]' and \"[redacted]\" ok",
                CredentialRedactor.redact("db '" + uri + "' and \"" + uri + "\" ok"));
        assertEquals("{\"url\":\"[redacted]\",\"port\":22}",
                CredentialRedactor.redact("{\"url\":\"" + uri + "\",\"port\":22}"));
        assertEquals("[redacted]", CredentialRedactor.redact("mongo\033[32mdb+srv\033[0m://demo@host/db"));
        String page = "Go to https://relay.jadaptive.cloud/s/example for help";
        assertEquals(page, CredentialRedactor.redact(page));
    }
}
