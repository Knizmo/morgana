package com.morgana.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.AuditLogDao;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.dao.UserDao;
import com.morgana.dao.VaultEntryDao;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import com.morgana.service.audit.AuditService;
import com.morgana.service.auditor.WekaPasswordClassifier;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.crypto.CryptoService;
import com.morgana.service.crypto.EncryptedPayload;
import com.morgana.service.crypto.WrappedDek;
import com.morgana.service.session.AuthenticationFailedException;
import com.morgana.service.session.AutoLockService;
import com.morgana.service.session.BackupService;
import com.morgana.service.session.InvalidBackupException;
import com.morgana.service.session.VaultLockedException;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.service.session.VaultTamperedException;
import com.morgana.ui.auth.MasterPasswordPolicy;
import com.morgana.ui.auth.UnlockThrottle;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * One misuse-case test per applicable OWASP Top 10:2025 category (#21, docs/OWASP_TOP10.md):
 * A01, A03, A04, A07, A08 and A10. Test names carry the category.
 */
class OwaspMisuseCaseTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final char[] MASTER_PASSWORD = "master-password".toCharArray();

    @TempDir
    Path tempDir;

    // --- A01 Broken Access Control -------------------------------------------------------

    @Test
    void a01_lockedVaultAndForeignRowsAreRefused() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("a01.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            DecryptedEntry own = session.createEntry("Bank", "alice-user", "pw".toCharArray(),
                    null, Category.LOGIN);
            long ownerId = session.vaultUser().orElseThrow().userId();

            // A second user and a row that does not belong to the unlocked session.
            UserDao userDao = new UserDao(database.dataSource());
            VaultEntryDao entryDao = new VaultEntryDao(database.dataSource());
            User foreignUser = userDao.insert(new User(0, "mallory", new byte[16],
                    Argon2Params.DEFAULT.toStorageString(), new byte[48], new byte[12],
                    Instant.now(), Instant.now()));
            long foreignEntryId = entryDao.insert(foreignUser.userId(), id -> new EncryptedEntry(
                    id, foreignUser.userId(), new byte[24], new byte[12], new byte[24],
                    new byte[12], new byte[24], new byte[12], null, null, Category.LOGIN,
                    Instant.now(), Instant.now(), Instant.now())).entryId();

            session.lock();
            assertThrows(VaultLockedException.class, session::getEntries);
            assertThrows(VaultLockedException.class, () -> session.getEntry(own.entryId()));
            assertThrows(VaultLockedException.class, () -> session.createEntry("X", "y",
                    "pw".toCharArray(), null, Category.LOGIN));
            assertThrows(VaultLockedException.class, () -> session.updateEntry(own.entryId(),
                    "X", "y", "pw".toCharArray(), null, Category.LOGIN));
            assertThrows(VaultLockedException.class, () -> session.deleteEntry(own.entryId()));
            assertThrows(VaultLockedException.class, () -> session.getEntriesByCategory(Category.LOGIN));
            assertThrows(VaultLockedException.class, session::countEntriesByCategory);
            assertThrows(VaultLockedException.class, () -> session.recordSecretReveal(own.entryId()));
            assertThrows(VaultLockedException.class, () -> session.recordSecretCopy(own.entryId()));
            assertThrows(VaultLockedException.class,
                    () -> session.withUnlockedEntries(entries -> entries));

            session.unlock("alice", MASTER_PASSWORD);
            assertTrue(session.getEntry(foreignEntryId).isEmpty());
            assertFalse(session.getEntries().stream()
                    .anyMatch(entry -> entry.entryId() == foreignEntryId));
            assertThrows(IllegalArgumentException.class, () -> session.updateEntry(foreignEntryId,
                    "X", "y", "pw".toCharArray(), null, Category.LOGIN));
            assertThrows(IllegalArgumentException.class,
                    () -> session.deleteEntry(foreignEntryId));

            // The DAO is owner-scoped too: a buggy caller cannot touch the foreign row.
            EncryptedEntry foreign = entryDao.findById(foreignEntryId).orElseThrow();
            assertFalse(entryDao.update(ownerId, foreign, false));
            assertFalse(entryDao.deleteById(ownerId, foreignEntryId));
            assertTrue(entryDao.findById(foreignEntryId).isPresent());
        }
    }

    // --- A03 Software Supply Chain Failures ----------------------------------------------

    @Test
    void a03_supplyChainBuildInputsArePinned() throws Exception {
        Path root = Path.of(System.getProperty("user.dir"));
        String pom = Files.readString(root.resolve("pom.xml"));
        assertTrue(pom.contains("<maven.compiler.release>21</maven.compiler.release>"));
        Matcher dependency = Pattern.compile("(?s)<dependency>(.*?)</dependency>").matcher(pom);
        Pattern version = Pattern.compile("<version>([^<]+)</version>");
        int checkedDependencies = 0;
        while (dependency.find()) {
            Matcher v = version.matcher(dependency.group(1));
            assertTrue(v.find(), "dependency has no explicit version: " + dependency.group(1));
            String value = v.group(1).trim();
            assertFalse(value.toUpperCase().contains("LATEST")
                            || value.toUpperCase().contains("RELEASE")
                            || value.contains("[") || value.contains("("),
                    "dependency version must be pinned, not a range: " + value);
            assertTrue(value.startsWith("${") && value.endsWith("}")
                            || value.matches("[0-9][0-9A-Za-z.\\-]*"),
                    "dependency version must be exact: " + value);
            checkedDependencies++;
        }
        assertTrue(checkedDependencies >= 5);

        String wrapper = Files.readString(
                root.resolve(".mvn/wrapper/maven-wrapper.properties"));
        assertTrue(Pattern.compile("distributionSha256Sum=[0-9a-f]{64}")
                .matcher(wrapper).find(), "Maven wrapper must pin its SHA-256 checksum");

        String workflow = Files.readString(root.resolve(".github/workflows/ci.yml"));
        int pinnedActions = 0;
        for (String line : workflow.split("\\R")) {
            String trimmed = line.strip();
            if (!trimmed.contains("uses:")) {
                continue;
            }
            String use = trimmed.substring(trimmed.indexOf("uses:") + "uses:".length()).strip();
            int comment = use.indexOf(" #");
            if (comment >= 0) {
                use = use.substring(0, comment).strip();
            }
            int at = use.lastIndexOf('@');
            assertTrue(at > 0 && use.substring(at + 1).matches("[0-9a-f]{40}"),
                    "CI action must be pinned to a full commit SHA: " + trimmed);
            pinnedActions++;
        }
        assertTrue(pinnedActions >= 2, "expected pinned GitHub Actions in CI");

        assertTrue(Files.exists(root.resolve(".github/dependabot.yml")),
                "Dependabot config must be present");
        assertTrue(Files.exists(root.resolve(".gitattributes")),
                ".gitattributes must be present");
    }

    // --- A04 Cryptographic Failures ------------------------------------------------------

    @Test
    void a04TamperingAndWeakCryptoParametersAreRejected() throws Exception {
        assertEquals(65536, Argon2Params.DEFAULT.memoryKiB());
        assertEquals(3, Argon2Params.DEFAULT.iterations());
        assertEquals(1, Argon2Params.DEFAULT.parallelism());
        assertEquals(32, Argon2Params.DEFAULT.hashLength());
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2Params(1024, 3, 1, 32), "too-cheap Argon2 memory");
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=19,m=65536,t=3,p=1,h=16"));

        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "secret".getBytes();
        EncryptedPayload payload = CryptoService.encrypt(dek, plaintext, 7L, "password_enc");
        EncryptedPayload again = CryptoService.encrypt(dek, plaintext, 7L, "password_enc");
        assertFalse(Arrays.equals(payload.iv(), again.iv()), "IVs must never be reused");
        assertArrayEquals(plaintext, CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), 7L, "password_enc"));

        byte[] badCiphertext = payload.ciphertext();
        badCiphertext[0] ^= 0x01;
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                badCiphertext, payload.iv(), 7L, "password_enc"));
        byte[] badIv = payload.iv();
        badIv[0] ^= 0x01;
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), badIv, 7L, "password_enc"));
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), 8L, "password_enc"));
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), 7L, "username_enc"));
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(
                CryptoService.generateDek(), payload.ciphertext(), payload.iv(), 7L,
                "password_enc"));

        WrappedDek wrapped = CryptoService.wrapDek(dek, MASTER_PASSWORD, 1L, TEST_PARAMS);
        assertThrows(AEADBadTagException.class, () -> CryptoService.unwrapDek(
                "wrong-password".toCharArray(), wrapped, 1L));
        assertThrows(AEADBadTagException.class, () -> CryptoService.unwrapDek(
                MASTER_PASSWORD, wrapped, 2L));
    }

    // --- A07 Authentication Failures -----------------------------------------------------

    @Test
    void a07_weakMasterPasswordsWrongUnlockAndBruteForceAreHandled() throws Exception {
        assertFalse(MasterPasswordPolicy.isAcceptable("short".toCharArray()));
        assertFalse(MasterPasswordPolicy.isAcceptable("passwordpassword".toCharArray()));
        assertTrue(MasterPasswordPolicy.isAcceptable("correct horse battery staple".toCharArray()));
        assertEquals(Duration.ofMinutes(2), AutoLockService.DEFAULT_TIMEOUT);

        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("a07.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            session.lock();

            AuthenticationFailedException wrongUser = assertThrows(
                    AuthenticationFailedException.class,
                    () -> session.unlock("bob", MASTER_PASSWORD));
            AuthenticationFailedException wrongPassword = assertThrows(
                    AuthenticationFailedException.class,
                    () -> session.unlock("alice", "wrong".toCharArray()));
            assertEquals("Invalid credentials", wrongUser.getMessage());
            assertEquals(wrongUser.getMessage(), wrongPassword.getMessage(),
                    "wrong user and wrong password must be indistinguishable");

            assertThrows(AuthenticationFailedException.class,
                    () -> session.unlock("alice", "wrong2".toCharArray()));
            assertEquals(2, session.failedUnlocksSinceLastUnlock());
            assertTrue(UnlockThrottle.delayMillisFor(3) > 0);
            assertTrue(UnlockThrottle.delayMillisFor(4) > UnlockThrottle.delayMillisFor(3));

            session.unlock("alice", MASTER_PASSWORD);
            assertEquals(0, session.failedUnlocksSinceLastUnlock());

            assertThrows(AuthenticationFailedException.class,
                    () -> session.changeMasterPassword("wrong-current".toCharArray(),
                            "new-master-password".toCharArray()));
            session.changeMasterPassword(MASTER_PASSWORD, "new-master-password".toCharArray());
            session.lock();
            assertThrows(AuthenticationFailedException.class,
                    () -> session.unlock("alice", MASTER_PASSWORD));
            session.unlock("alice", "new-master-password".toCharArray());
            assertTrue(session.isUnlocked());
            session.close();
        }
    }

    // --- A08 Software or Data Integrity Failures ----------------------------------------

    @Test
    void a08_tamperedBackupAndModelHashAreRejected() throws Exception {
        // The shipped model must match the SHA-256 pinned in the classifier.
        var modelField = WekaPasswordClassifier.class.getDeclaredField("MODEL_SHA256");
        modelField.setAccessible(true);
        String pinned = (String) modelField.get(null);
        byte[] modelBytes;
        try (InputStream in = WekaPasswordClassifier.class.getResourceAsStream(
                "/models/auditor.model")) {
            assertNotNull(in);
            modelBytes = in.readAllBytes();
        }
        String actual = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(modelBytes));
        assertEquals(pinned, actual, "auditor.model must match the pinned SHA-256");
        assertTrue(WekaPasswordClassifier.loadFromClasspath().isPresent());

        // A tampered backup must fail before touching the vault.
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("a08.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            AuditService audit = new AuditService(database.dataSource());
            BackupService backup = new BackupService(session, audit, TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            session.createEntry("Bank", "alice-user", "secret".toCharArray(), null,
                    Category.LOGIN);
            Path file = tempDir.resolve("vault.backup");
            backup.exportTo(file, MASTER_PASSWORD);

            byte[] bytes = Files.readAllBytes(file);
            bytes[bytes.length - 1] ^= 0x01;
            Files.write(file, bytes);

            assertThrows(InvalidBackupException.class,
                    () -> backup.importFrom(file, MASTER_PASSWORD));
            assertEquals(1, session.getEntries().size(),
                    "a tampered backup must not modify the existing vault");
            session.close();
        }
    }

    // --- A10 Mishandling of Exceptional Conditions ---------------------------------------

    @Test
    void a10_tamperedVaultFailsClosedWithoutPartialPlaintext() throws Exception {
        Path file = tempDir.resolve("a10.db");
        long ownerId;
        try (DatabaseConfig database = DatabaseConfig.forFile(file)) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            session.createEntry("Bank", "alice-user", "secret".toCharArray(), null,
                    Category.LOGIN);
            ownerId = session.vaultUser().orElseThrow().userId();
            session.close();
        }
        try (DatabaseConfig tamperDb = DatabaseConfig.forFile(file);
                Connection connection = tamperDb.dataSource().getConnection();
                PreparedStatement select = connection.prepareStatement(
                        "SELECT password_enc FROM vault_entries WHERE entry_id = 1");
                ResultSet resultSet = select.executeQuery()) {
            assertTrue(resultSet.next());
            byte[] encrypted = resultSet.getBytes(1);
            encrypted[0] ^= 0x01;
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE vault_entries SET password_enc = ? WHERE entry_id = 1")) {
                update.setBytes(1, encrypted);
                update.executeUpdate();
            }
        }

        try (DatabaseConfig database = DatabaseConfig.forFile(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            assertThrows(VaultTamperedException.class,
                    () -> session.unlock("alice", MASTER_PASSWORD));
            assertFalse(session.isUnlocked());
            assertThrows(VaultLockedException.class, session::getEntries);
            assertThrows(VaultLockedException.class, () -> session.getEntry(1L));
            assertTrue(new AuditLogDao(database.dataSource()).findByUserId(ownerId).stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.TAMPER_DETECTED));
            session.close();
        }
    }

    @Test
    void a10_lockStillWipesWhenWritingTheAuditEventFails() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("a10-lock.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            DecryptedEntry entry = session.createEntry("Bank", "alice-user",
                    "secret".toCharArray(), null, Category.LOGIN);
            char[] passwordRef = entry.password();
            try (Connection connection = database.dataSource().getConnection();
                    Statement statement = connection.createStatement()) {
                statement.execute("""
                        CREATE TRIGGER fail_lock_audit BEFORE INSERT ON audit_logs
                        WHEN NEW.event_type = 'LOCK'
                        BEGIN SELECT RAISE(ABORT, 'forced failure'); END
                        """);
            }

            session.lock();

            assertFalse(session.isUnlocked(), "an audit failure must not keep the vault unlocked");
            assertArrayEquals(new char[passwordRef.length], passwordRef);
            assertThrows(VaultLockedException.class, session::getEntries);
        }
    }
}