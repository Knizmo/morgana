package com.morgana;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AppFolderTest {

    @TempDir
    Path temp;

    @Test
    void onlyTheCurrentUserCanOpenTheFolder() throws IOException {
        Path folder = AppFolder.prepare(temp.resolve("Morgana"));

        AclFileAttributeView view = Files.getFileAttributeView(folder, AclFileAttributeView.class);
        if (view != null) { // Windows
            List<AclEntry> acl = view.getAcl();
            assertEquals(1, acl.size(), "exactly one account may have access");
            String account = acl.get(0).principal().getName();
            assertTrue(account.endsWith(System.getProperty("user.name")), "unexpected account " + account);
        } else { // Linux, as in CI
            assertEquals("rwx------",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)));
        }
    }

    @Test
    void preparingAgainKeepsTheExistingVault() throws IOException {
        Path folder = AppFolder.prepare(temp.resolve("Morgana"));
        Files.writeString(folder.resolve("morgana.db"), "vault");

        AppFolder.prepare(folder);

        assertEquals("vault", Files.readString(folder.resolve("morgana.db")));
    }
}
