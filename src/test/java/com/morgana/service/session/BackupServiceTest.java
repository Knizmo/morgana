package com.morgana.service.session;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BackupServiceTest {

    private static final Argon2Params LIGHT = new Argon2Params(8192, 1, 1, 32);
    private static final String USERNAME = "local-user";
    private static final char[] MASTER_PASSWORD = "master-password".toCharArray();

    @TempDir
    Path tempDir;

    private VaultFixture vault;

    @BeforeEach
    void setUp() throws Exception {
        vault = new VaultFixture(tempDir.resolve("vault.db"));
    }

    @AfterEach
    void tearDown() {
        vault.close();
    }

    @Test
    void exportImportRoundTripRestoresEntriesIntoAnotherVault() throws Exception {
        vault.session.createEntry("Bank of Example", "alice", "s3cret-pw".toCharArray(),
                "my notes".toCharArray(), Category.LOGIN);
        vault.session.createEntry("Cloud API", "api-user", "api-key-value".toCharArray(), null,
                Category.API_KEY);
        vault.session.createEntry("Laptop", "admin", "card-pin".toCharArray(),
                "".toCharArray(), Category.CARD);
        vault.session.createEntry("Wifi", "home", "note-only".toCharArray(), "note body".toCharArray(),
                Category.NOTE);
        List<DecryptedEntry> original = vault.session.getEntries();
        Path file = tempDir.resolve("vault.backup");

        vault.backup.exportTo(file, MASTER_PASSWORD);

        byte[] raw = Files.readAllBytes(file);
        assertTrue(raw.length > 60, "file must contain the header and ciphertext");
        assertEquals("MORGANAB", new String(raw, 0, 8, ISO_8859_1));
        String asText = new String(raw, ISO_8859_1);
        for (String secret : List.of("s3cret-pw", "api-key-value", "card-pin", "note-only",
                "Bank of Example", "Cloud API", "my notes")) {
            assertFalse(asText.contains(secret),
                    "backup file must not contain plaintext '" + secret + "'");
        }

        try (VaultFixture restored = new VaultFixture(tempDir.resolve("restored.db"))) {
            int imported = restored.backup.importFrom(file, MASTER_PASSWORD);

            assertEquals(original.size(), imported);
            List<DecryptedEntry> restoredEntries = restored.session.getEntries();
            assertEquals(original.size(), restoredEntries.size());
            for (int i = 0; i < original.size(); i++) {
                DecryptedEntry expected = original.get(i);
                DecryptedEntry actual = restoredEntries.get(i);
                assertEquals(expected.serviceName(), actual.serviceName());
                assertEquals(expected.username(), actual.username());
                assertArrayEquals(expected.password(), actual.password());
                assertEquals(expected.notes() == null, actual.notes() == null);
                if (expected.notes() != null) {
                    assertArrayEquals(expected.notes(), actual.notes());
                }
                assertEquals(expected.category(), actual.category());
            }
            assertTrue(restored.audit.allEvents(restored.ownerId()).stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.IMPORT_BACKUP),
                    "import must be recorded through the audit service");
        }

        vault.session.lock();
        vault.session.unlock(USERNAME, MASTER_PASSWORD);
        assertTrue(vault.audit.allEvents(vault.ownerId()).stream()
                .anyMatch(e -> e.eventType() == AuditEventType.EXPORT_BACKUP),
                "export must be recorded through the audit service");
    }

    @Test
    void wrongPasswordFailsCleanlyAndChangesNothing() throws Exception {
        vault.session.createEntry("Service", "bob", "pw".toCharArray(), null, Category.LOGIN);
        Path file = tempDir.resolve("vault.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);

        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, "wrong-password".toCharArray()));

        assertEquals(1, vault.session.getEntries().size());
        assertEquals("Service", vault.session.getEntries().get(0).serviceName());
        assertFalse(Files.exists(tempDir.resolve("never-written.backup")));
        assertThrows(AuthenticationFailedException.class,
                () -> vault.backup.exportTo(tempDir.resolve("never-written.backup"),
                        "wrong-password".toCharArray()));
        assertFalse(Files.exists(tempDir.resolve("never-written.backup")),
                "a failed export must not leave a file behind");
    }

    @Test
    void tamperedCiphertextFailsCleanlyAndChangesNothing() throws Exception {
        vault.session.createEntry("Service", "bob", "pw".toCharArray(), null, Category.LOGIN);
        Path file = tempDir.resolve("vault.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);
        byte[] raw = Files.readAllBytes(file);
        raw[raw.length - 1] ^= 0x01;
        Files.write(file, raw);

        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        assertEquals(1, vault.session.getEntries().size());
        assertEquals(0, vault.audit.allEvents(vault.ownerId()).stream()
                .filter(e -> e.eventType() == AuditEventType.IMPORT_BACKUP).count(),
                "a failed import must not be recorded as a successful import");
    }

    @Test
    void tamperedHeaderMagicOrVersionIsRejected() throws Exception {
        vault.session.createEntry("Service", "bob", "pw".toCharArray(), null, Category.LOGIN);
        Path file = tempDir.resolve("vault.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);
        byte[] original = Files.readAllBytes(file);

        byte[] badMagic = original.clone();
        badMagic[0] = 'X';
        Files.write(file, badMagic);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        byte[] badVersion = original.clone();
        badVersion[8] = 0;
        badVersion[11] = 99;
        Files.write(file, badVersion);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        assertEquals(1, vault.session.getEntries().size());
    }

    @Test
    void tamperedHeaderFieldsBoundAsAadAreRejectedByTheTag() throws Exception {
        vault.session.createEntry("Service", "bob", "pw".toCharArray(), null, Category.LOGIN);
        Path file = tempDir.resolve("vault.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);
        byte[] original = Files.readAllBytes(file);

        // IV is the last 12 bytes of the 60-byte header: flip one bit.
        byte[] badIv = original.clone();
        badIv[60 - 1] ^= 0x01;
        Files.write(file, badIv);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        // Salt starts at offset 32: flip one bit.
        byte[] badSalt = original.clone();
        badSalt[32] ^= 0x01;
        Files.write(file, badSalt);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        // Memory parameter (offset 16..19) changed to another in-bounds value: the derived key
        // changes and the GCM tag fails.
        byte[] badParams = original.clone();
        badParams[16] = 0;
        badParams[17] = 0;
        badParams[18] = 0x20;
        badParams[19] = 0x01; // 8193 KiB
        Files.write(file, badParams);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));

        assertEquals(1, vault.session.getEntries().size());
    }

    @Test
    void truncatedOrGarbageFileIsRejectedBeforeTouchingTheDatabase() throws Exception {
        Path shortFile = tempDir.resolve("short.backup");
        Files.write(shortFile, new byte[] {1, 2, 3});
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(shortFile, MASTER_PASSWORD));

        Path garbage = tempDir.resolve("garbage.backup");
        byte[] garbageBytes = new byte[100];
        Files.write(garbage, garbageBytes);
        assertThrows(InvalidBackupException.class,
                () -> vault.backup.importFrom(garbage, MASTER_PASSWORD));

        assertTrue(vault.session.getEntries().isEmpty());
    }

    @Test
    void exportAndImportRequireAnUnlockedVault() throws Exception {
        Path file = tempDir.resolve("vault.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);
        vault.session.lock();

        assertThrows(VaultLockedException.class,
                () -> vault.backup.exportTo(file, MASTER_PASSWORD));
        assertThrows(VaultLockedException.class,
                () -> vault.backup.importFrom(file, MASTER_PASSWORD));
    }

    @Test
    void emptyVaultRoundTripsWithZeroEntries() throws Exception {
        Path file = tempDir.resolve("empty.backup");
        vault.backup.exportTo(file, MASTER_PASSWORD);

        try (VaultFixture restored = new VaultFixture(tempDir.resolve("restored-empty.db"))) {
            assertEquals(0, restored.backup.importFrom(file, MASTER_PASSWORD));
            assertTrue(restored.session.getEntries().isEmpty());
            assertTrue(restored.audit.allEvents(restored.ownerId()).stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.IMPORT_BACKUP));
        }
    }

    /** A vault database + session + audit service + backup service over one temp file. */
    private static final class VaultFixture implements AutoCloseable {

        private final DatabaseConfig database;
        private final VaultSessionManager session;
        private final AuditService audit;
        private final BackupService backup;

        private VaultFixture(Path databaseFile) throws Exception {
            this.database = DatabaseConfig.forFile(databaseFile);
            try {
                new MigrationRunner(database.dataSource()).migrate();
                this.session = new VaultSessionManager(database.dataSource(), LIGHT);
                this.audit = new AuditService(database.dataSource());
                this.backup = new BackupService(session, audit, LIGHT);
                session.createVault(USERNAME, MASTER_PASSWORD);
            } catch (Exception e) {
                database.close();
                throw e;
            }
        }

        private long ownerId() throws java.sql.SQLException {
            return session.vaultUser().orElseThrow().userId();
        }

        @Override
        public void close() {
            session.close();
            database.close();
        }
    }
}
