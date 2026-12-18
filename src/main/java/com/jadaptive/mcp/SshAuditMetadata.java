package com.jadaptive.mcp;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import com.sshtools.common.ssh.SshConnection;
import com.sshtools.common.ssh.SshException;
import com.sshtools.common.ssh.components.SshPublicKey;

final class SshAuditMetadata {
    private SshAuditMetadata() {}

    static String fingerprint(SshPublicKey key) throws SshException {
        try {
            return "SHA256:" + Base64.getEncoder().withoutPadding()
                    .encodeToString(MessageDigest.getInstance("SHA-256").digest(key.getEncoded()));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static String connection(SshConnection connection) {
        return "KEX: " + algorithm(connection.getKeyExchangeInUse())
                + "\nHost key: " + algorithm(connection.getHostKeyInUse())
                + "\nClient -> Server: " + algorithms(connection.getCipherInUseCS(),
                        connection.getMacInUseCS(), connection.getCompressionInUseCS())
                + "\nServer -> Client: " + algorithms(connection.getCipherInUseSC(),
                        connection.getMacInUseSC(), connection.getCompressionInUseSC());
    }

    private static String algorithms(String cipher, String mac, String compression) {
        return "cipher=" + algorithm(cipher) + " mac=" + algorithm(mac)
                + " compression=" + algorithm(compression);
    }

    private static String algorithm(String value) {
        if ("<implicit>".equals(value)) return "implicit";
        if (value == null || value.length() > 128 || !value.matches("[A-Za-z0-9@._+:-]+")) return "";
        return value;
    }
}
