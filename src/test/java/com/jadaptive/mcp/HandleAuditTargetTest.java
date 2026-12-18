package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

class HandleAuditTargetTest {

    private static final String ALICE = "alice-session";
    private static final String BOB = "bob-session";

    @Test
    void retainsRetiredTargetOnlyForItsOwner() {
        HandleRegistry.AuditTargetCache cache = new HandleRegistry.AuditTargetCache(Clock.systemUTC());
        String handle = "ssh-synthetic";

        cache.record(handle, ALICE, "alice@example.invalid:2222");
        assertEquals("alice@example.invalid:2222", cache.target(handle, ALICE).orElseThrow());
        assertTrue(cache.target(handle, BOB).isEmpty());

        cache.retire(handle);

        assertEquals("alice@example.invalid:2222", cache.target(handle, ALICE).orElseThrow());
        assertTrue(cache.target(handle, BOB).isEmpty());
    }

    @Test
    void expiresRetiredTargetsAtTheRetentionBoundary() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        HandleRegistry.AuditTargetCache cache = new HandleRegistry.AuditTargetCache(clock);
        String handle = "ssh-expiring";

        cache.record(handle, ALICE, "alice@example.invalid:2200");
        cache.retire(handle);
        clock.advance(HandleRegistry.AUDIT_TOMBSTONE_RETENTION.minusNanos(1));
        assertTrue(cache.target(handle, ALICE).isPresent());

        clock.advance(Duration.ofNanos(1));
        assertTrue(cache.target(handle, ALICE).isEmpty());
    }

    @Test
    void evictsTheOldestRetiredTargetBeyondTheCountBound() {
        HandleRegistry.AuditTargetCache cache = new HandleRegistry.AuditTargetCache(Clock.systemUTC());

        for (int i = 0; i <= HandleRegistry.AUDIT_TOMBSTONE_LIMIT; i++) {
            String handle = "ssh-" + i;
            cache.record(handle, ALICE, "user" + i + "@example.invalid:" + (2200 + i));
            cache.retire(handle);
        }

        assertTrue(cache.target("ssh-0", ALICE).isEmpty());
        assertTrue(cache.target("ssh-1", ALICE).isPresent());
        assertTrue(cache.target("ssh-" + HandleRegistry.AUDIT_TOMBSTONE_LIMIT, ALICE).isPresent());
    }

    private static final class MutableClock extends Clock {
        private Instant instant;
        private final ZoneId zone;

        MutableClock(Instant instant) {
            this(instant, ZoneOffset.UTC);
        }

        private MutableClock(Instant instant, ZoneId zone) {
            this.instant = instant;
            this.zone = zone;
        }

        @Override
        public ZoneId getZone() {
            return zone;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return new MutableClock(instant, zone);
        }

        @Override
        public synchronized Instant instant() {
            return instant;
        }

        synchronized void advance(Duration duration) {
            instant = instant.plus(duration);
        }
    }
}
