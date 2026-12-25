package com.morgana;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;

/**
 * Morgana's private data folder: {@code %APPDATA%\Morgana} on Windows, {@code ~/.morgana} elsewhere.
 *
 * <p>Only the current user may open it, so another account on the same computer cannot copy the
 * encrypted vault and try to crack it offline (OWASP A01).
 */
final class AppFolder {

    private AppFolder() {
    }

    /** Creates the folder if needed, restricts it to the current user and returns it. */
    static Path prepare() throws IOException {
        String appData = System.getenv("APPDATA");
        Path folder = appData != null
                ? Path.of(appData, "Morgana")
                : Path.of(System.getProperty("user.home"), ".morgana");
        return prepare(folder);
    }

    /** Package-visible so tests can use a temporary folder. */
    static Path prepare(Path folder) throws IOException {
        Files.createDirectories(folder);
        AclFileAttributeView acl = Files.getFileAttributeView(folder, AclFileAttributeView.class);
        if (acl != null) { // Windows
            acl.setAcl(List.of(fullAccessFor(currentUser(folder))));
        } else { // Linux and macOS
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
        return folder;
    }

    private static AclEntry fullAccessFor(UserPrincipal user) {
        return AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(user)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                // Files created inside the folder get the same rule.
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT)
                .build();
    }

    private static UserPrincipal currentUser(Path folder) throws IOException {
        String name = System.getProperty("user.name");
        String domain = System.getenv("USERDOMAIN");
        return folder.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(domain == null ? name : domain + "\\" + name);
    }
}
