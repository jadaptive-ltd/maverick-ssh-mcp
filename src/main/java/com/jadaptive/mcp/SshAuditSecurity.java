package com.jadaptive.mcp;

import com.sshtools.common.ssh.SecureComponent;
import com.sshtools.common.ssh.SecurityLevel;
import com.sshtools.common.ssh.SshConnection;
import com.sshtools.common.ssh.components.ComponentFactory;
import com.sshtools.synergy.ssh.SshContext;

final class SshAuditSecurity {
    private SshAuditSecurity() {}

    static String level(SshConnection connection) {
        try {
            if (connection == null
                    || !(connection.getContext() instanceof SshContext context)) {
                return "UNKNOWN";
            }

            SecurityLevel minimum = null;
            minimum = minimum(minimum, context.supportedKeyExchanges(),
                    connection.getKeyExchangeInUse());
            minimum = minimum(minimum, context.supportedPublicKeys(),
                    connection.getHostKeyInUse());
            minimum = minimum(minimum, context.supportedCiphersCS(),
                    connection.getCipherInUseCS());
            minimum = minimum(minimum, context.supportedCiphersSC(),
                    connection.getCipherInUseSC());
            minimum = minimumMac(minimum, context.supportedMacsCS(),
                    connection.getMacInUseCS());
            minimum = minimumMac(minimum, context.supportedMacsSC(),
                    connection.getMacInUseSC());
            return minimum.name();
        } catch (Exception e) {
            return "UNKNOWN";
        }
    }

    private static SecurityLevel minimumMac(SecurityLevel minimum,
            ComponentFactory<? extends SecureComponent> factory, String name) throws com.sshtools.common.ssh.SshException {
        return "<implicit>".equals(name) ? minimum : minimum(minimum, factory, name);
    }

    private static SecurityLevel minimum(SecurityLevel minimum,
            ComponentFactory<? extends SecureComponent> factory, String name) throws com.sshtools.common.ssh.SshException {
        if (factory == null || name == null) {
            throw new IllegalStateException("Unresolved negotiated SSH component");
        }
        SecureComponent component = factory.getInstance(name);
        SecurityLevel level = component == null ? null : component.getSecurityLevel();
        if (level == null) {
            throw new IllegalStateException("Unrated negotiated SSH component");
        }
        return minimum == null || level.ordinal() < minimum.ordinal() ? level : minimum;
    }
}
