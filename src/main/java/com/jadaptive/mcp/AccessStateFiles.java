package com.jadaptive.mcp;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;

final class AccessStateFiles {
    private AccessStateFiles() {}

    static void createPrivateDirectory(Path directory) throws IOException {
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Access state path is not a directory");
            }
            verifyOwnerOnly(directory);
            return;
        }
        Files.createDirectories(directory);
        if (Files.getFileStore(directory).supportsFileAttributeView(
                PosixFileAttributeView.class)) {
            Files.setPosixFilePermissions(
                    directory, PosixFilePermissions.fromString("rwx------"));
        } else {
            restrictAclToOwner(directory, true);
        }
        verifyOwnerOnly(directory);
    }

    static void verifyOwnerOnly(Path path) throws IOException {
        if (Files.getFileStore(path).supportsFileAttributeView(
                PosixFileAttributeView.class)
                && Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
                        .stream()
                        .anyMatch(permission ->
                                !java.util.Set.of(java.nio.file.attribute.PosixFilePermission.OWNER_READ, java.nio.file.attribute.PosixFilePermission.OWNER_WRITE).contains(permission)
                                        && !(Files.isDirectory(
                                                path, LinkOption.NOFOLLOW_LINKS)
                                                && permission
                                                        == java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE))) {
            throw new IOException("Access state file is accessible by group or others: " + path);
        }
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null && !Files.getFileStore(path).supportsFileAttributeView(PosixFileAttributeView.class)) {
            throw new IOException("This filesystem cannot verify private access state");
        }
        if (acl != null && !Files.getFileStore(path).supportsFileAttributeView(
                PosixFileAttributeView.class)) {
            java.nio.file.attribute.UserPrincipal owner = Files.getOwner(
                    path, LinkOption.NOFOLLOW_LINKS);
            for (AclEntry entry : acl.getAcl()) {
                if (!owner.equals(entry.principal())) {
                    throw new IOException(
                            "Access state path has a non-owner ACL entry: " + path);
                }
            }
            if (!acl.getAcl().stream().anyMatch(entry ->
                    owner.equals(entry.principal())
                            && entry.type() == AclEntryType.ALLOW)) {
                throw new IOException(
                        "Access state path has no owner ACL entry: " + path);
            }
        }
    }

    static Path createOwnerOnlyTempFile(
            Path directory, String prefix, String suffix) throws IOException {
        Path temporary;
        if (Files.getFileStore(directory).supportsFileAttributeView(
                PosixFileAttributeView.class)) {
            temporary = Files.createTempFile(
                    directory,
                    prefix,
                    suffix,
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
        } else {
            AclFileAttributeView directoryAcl =
                    Files.getFileAttributeView(directory, AclFileAttributeView.class);
            if (directoryAcl == null) {
                throw new IOException(
                        "This filesystem cannot protect access secrets with POSIX or ACL permissions");
            }
            verifyOwnerOnly(directory);
            temporary = Files.createTempFile(directory, prefix, suffix);
            restrictAclToOwner(temporary, false);
        }
        verifyOwnerOnly(temporary);
        return temporary;
    }

    static void restrictAclToOwner(Path path, boolean directory)
            throws IOException {
        AclFileAttributeView acl =
                Files.getFileAttributeView(
                        path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            throw new IOException(
                    "This filesystem cannot protect access secrets with an owner ACL");
        }
        java.nio.file.attribute.UserPrincipal owner =
                Files.getOwner(path, LinkOption.NOFOLLOW_LINKS);
        AclEntry.Builder entry = AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(owner)
                .setPermissions(
                        directory
                                ? java.util.EnumSet.of(
                                        AclEntryPermission.READ_DATA,
                                        AclEntryPermission.WRITE_DATA,
                                        AclEntryPermission.APPEND_DATA,
                                        AclEntryPermission.READ_NAMED_ATTRS,
                                        AclEntryPermission.WRITE_NAMED_ATTRS,
                                        AclEntryPermission.EXECUTE,
                                        AclEntryPermission.DELETE_CHILD,
                                        AclEntryPermission.READ_ATTRIBUTES,
                                        AclEntryPermission.WRITE_ATTRIBUTES,
                                        AclEntryPermission.READ_ACL,
                                        AclEntryPermission.WRITE_ACL,
                                        AclEntryPermission.WRITE_OWNER,
                                        AclEntryPermission.SYNCHRONIZE,
                                        AclEntryPermission.DELETE)
                                : java.util.EnumSet.of(
                                        AclEntryPermission.READ_DATA,
                                        AclEntryPermission.WRITE_DATA,
                                        AclEntryPermission.APPEND_DATA,
                                        AclEntryPermission.READ_NAMED_ATTRS,
                                        AclEntryPermission.WRITE_NAMED_ATTRS,
                                        AclEntryPermission.READ_ATTRIBUTES,
                                        AclEntryPermission.WRITE_ATTRIBUTES,
                                        AclEntryPermission.READ_ACL,
                                        AclEntryPermission.WRITE_ACL,
                                        AclEntryPermission.WRITE_OWNER,
                                        AclEntryPermission.SYNCHRONIZE,
                                        AclEntryPermission.DELETE));
        if (directory) {
            entry.setFlags(
                    java.util.EnumSet.of(
                            AclEntryFlag.FILE_INHERIT,
                            AclEntryFlag.DIRECTORY_INHERIT));
        }
        acl.setAcl(java.util.List.of(entry.build()));
    }

}
