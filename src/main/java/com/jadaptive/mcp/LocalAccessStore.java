package com.jadaptive.mcp;

import com.jadaptive.hsm.encrypt.SoftwareEncryptionProvider;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Base64;

public interface LocalAccessStore {
    enum Section { SSH_SERVERS, TOKENS }

    String read(Section section);

    void write(Section section, String expected, String value) throws IOException;

    SoftwareEncryptionProvider newSshEncryptionProvider() throws IOException;

    static String randomToken() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
