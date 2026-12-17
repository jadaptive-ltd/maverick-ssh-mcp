package com.jadaptive.mcp;

import java.time.Duration;
import java.util.Map;
import java.util.function.Supplier;

final class AuthenticationWait {
    private AuthenticationWait() {}

    // The broker can return processing before the SSH handshake finishes.
    static Map<?, ?> ready(Supplier<? extends Map<?, ?>> poll) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (true) {
            var result = poll.get();
            if (!"processing".equals(result.get("status"))) return result;
            if (System.nanoTime() >= deadline) {
                throw new AssertionError("SSH authentication still processing after 10 seconds");
            }
            Thread.sleep(100);
        }
    }

    static Map<?, ?> ready(SshAuthenticationBroker.Request request) throws InterruptedException {
        return ready(request::publicStatus);
    }
}
