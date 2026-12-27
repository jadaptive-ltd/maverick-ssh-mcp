package com.jadaptive.mcp;

import static org.junit.jupiter.api.Assertions.*;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;

class SecureRelayProviderTest {
    private InteractionProvider.Challenge key(String method) {
        return new InteractionProvider.Challenge("request","challenge","authentication_required",method,
                "target",2222,"alice","SHA256:presented",Instant.now().plusSeconds(60),
                List.of(new InteractionProvider.Field("field-0","SSH host key (ssh-ed25519). Verify the fingerprint independently. Type replace to replace the saved key or reject to stop. Previously trusted: SHA256:old",false)),
                List.of(InteractionProvider.Retention.ONCE),false);
    }

    @Test void hostDecisions() {
        var fresh=key("host-key-new");
        var changed=key("host-key-changed");
        assertEquals(Map.of("field-0","trust"), SecureRelayProvider.hostAnswer(fresh,true));
        assertEquals(Map.of("field-0","replace"), SecureRelayProvider.hostAnswer(changed,true));
        for (var c:List.of(fresh,changed))
            assertEquals(Map.of("field-0","reject"),SecureRelayProvider.hostAnswer(c,false));
        var prompt=SecureRelayProvider.describe(changed);
        for(var part:List.of("REPLACE","alice@target:2222","SHA256:presented","ssh-ed25519","SHA256:old"))
            assertTrue(prompt.contains(part));
        assertFalse(prompt.contains("Type replace"));
        assertThrows(IllegalArgumentException.class,()->SecureRelayProvider.hostAnswer(key("password"),true));
    }

    @Test void missingPhoneCannotFallBack(@TempDir Path home) {
        var options=new SecureRelayOptions();
        options.enabled=true;
        assertThrows(java.io.IOException.class,()->options.configure(home));
    }
}
