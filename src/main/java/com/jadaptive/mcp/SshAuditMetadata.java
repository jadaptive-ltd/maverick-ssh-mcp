package com.jadaptive.mcp;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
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
        return connection(connection.getRemoteIdentification(), SshAuditSecurity.level(connection), connection.getKeyExchangeInUse(),
                connection.getHostKeyInUse(), connection.getCipherInUseSC(),
                connection.getMacInUseSC(), connection.getCompressionInUseSC(),
                connection.getCipherInUseCS(), connection.getMacInUseCS(),
                connection.getCompressionInUseCS());
    }

    static String connection(String remoteIdentifier, String security, String keyExchange, String hostKey,
            String serverClientCipher, String serverClientMac, String serverClientCompression,
            String clientServerCipher, String clientServerMac, String clientServerCompression) {
        return "identifier: " + identifier(remoteIdentifier)
                + "\nsecurity: " + security
                + "\nalgorithm: " + algorithm(keyExchange)
                + "\nhost key algorithm: " + algorithm(hostKey)
                + "\nserver->client " + algorithms(serverClientCipher, serverClientMac,
                        serverClientCompression)
                + "\nclient->server " + algorithms(clientServerCipher, clientServerMac,
                        clientServerCompression);
    }

    static String disconnection(SshToolAudit.Connection connection, Instant disconnectedAt) {
        Duration duration = Duration.between(connection.connectedAt(), disconnectedAt);
        if (duration.isNegative()) duration = Duration.ZERO;
        return "input bytes: " + connection.bytesIn().getAsLong()
                + "\noutput bytes: " + connection.bytesOut().getAsLong()
                + "\nconnected for: " + elapsed(duration);
    }

    private static String algorithms(String cipher, String mac, String compression) {
        return "cipher: " + algorithm(cipher) + " MAC: " + mac(mac)
                + " compression: " + algorithm(compression);
    }

    private static String identifier(String value) {
        if (value == null) return "";
        return value.codePoints()
                .filter(SshAuditMetadata::isPrintable)
                .limit(255)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
    }

    private static boolean isPrintable(int codePoint) {
        int type = Character.getType(codePoint);
        return type != Character.CONTROL && type != Character.FORMAT
                && type != Character.LINE_SEPARATOR && type != Character.PARAGRAPH_SEPARATOR;
    }

    private static String mac(String value) {
        return "<implicit>".equals(value) ? "<implicit>" : algorithm(value);
    }

    private static String algorithm(String value) {
        if ("<implicit>".equals(value)) return "<implicit>";
        if (value == null || value.length() > 128 || !value.matches("[A-Za-z0-9@._+:-]+")) return "";
        return value;
    }

    static String elapsed(Duration duration) {
        long seconds = duration.toSeconds();
        long milliseconds = duration.toMillisPart();
        if (milliseconds == 0) return seconds + (seconds == 1 ? " second" : " seconds");
        return seconds + "." + String.format(java.util.Locale.ROOT, "%03d", milliseconds)
                + " seconds";
    }
}
