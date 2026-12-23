package com.jadaptive.mcp;

import java.io.Closeable;
import java.io.IOException;
import com.sshtools.common.sftp.SftpStatusException;
import com.sshtools.common.ssh.SshException;
import java.time.Instant;
import java.util.function.Consumer;

import com.sshtools.client.sftp.SftpHandle;

/** A file's counters follow its handle, even when the same path is open twice. */
final class AuditedSftpFile implements Closeable {
    final String sftpHandle;
    final String path;
    private final SftpHandle handle;
    private long writtenBytes;
    private long readBytes;
    private boolean closed;
    private Runnable onClose;

    AuditedSftpFile(SftpHandle handle, String sftpHandle, String path) {
        this.handle = handle;
        this.sftpHandle = sftpHandle;
        this.path = path;
    }

    synchronized int read(long offset, byte[] buffer) throws IOException, SftpStatusException, SshException {
        if (closed) throw new IOException("File closed");
        int n = handle.read(offset, buffer, 0, buffer.length);
        if (n > 0) readBytes += n;
        return n;
    }

    synchronized void write(long offset, byte[] bytes) throws IOException, SftpStatusException, SshException {
        if (closed) throw new IOException("File closed");
        handle.write(offset, bytes, 0, bytes.length);
        writtenBytes += bytes.length;
    }

    synchronized String summary() {
        return path + " writtenBytes=" + writtenBytes + " readBytes=" + readBytes;
    }

    synchronized void auditClose(SshToolAudit opened, Consumer<SshToolAudit> audit) {
        onClose = () -> audit.accept(new SshToolAudit(Instant.now(), opened.source(),
                opened.sourceIp(), opened.transport(), "sftp_file_close", summary(),
                opened.target(), "Success", null, opened.actor()));
    }

    @Override
    public synchronized void close() throws IOException {
        if (closed) return;
        closed = true;
        handle.close();
        if (onClose != null) {
            try {
                onClose.run();
            } catch (RuntimeException ignored) {
                // Audit storage failures must not change the close result.
            }
        }
    }
}
