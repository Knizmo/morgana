package com.morgana.service.session;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.AuditLogDao;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.dao.UserDao;
import com.morgana.dao.VaultEntryDao;
import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.crypto.CryptoService;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultSessionManagerTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final String USERNAME = "local-user";

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private VaultSessionManager session;

    @BeforeEach
    void setUp() throws Exception {
        database = DatabaseConfig.forFile(tempDir.resolve("session.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(database.dataSource(), TEST_PARAMS);
    }

    @AfterEach
    void tearDown() {
        if (session != null) {
            session.close();
        }
        database.close();
    }

    @Test
    void createVaultStoresOnlyWrappedKeyMaterialAndLeavesTheVaultUnlocked() throws Exception {
        char[] password = "master-password".toCharArray();

        session.createVault(USERNAME, password);

        assertTrue(session.isUnlocked());
        assertTrue(session.hasVault());
        User owner = session.vaultUser().orElseThrow();
        assertEquals(USERNAME, owner.username());
        assertEquals(16, owner.kdfSalt().length);
        assertEquals(12, owner.wrappedDekIv().length);
        assertEquals(CryptoService.WRAPPED_DEK_LENGTH, owner.encryptedDek().length,
                "only the 48-byte wrapped DEK may reach disk, never the 32-byte DEK");
        assertFalse(Arrays.equals(new byte[32], owner.encryptedDek()));
        assertEquals(TEST_PARAMS.toStorageString(), owner.argon2Params());
    }

    @Test
    void wrongPasswordFailsUnlockAndLeavesTheVaultLocked() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        session.lock();

        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock(USERNAME, "wrong-password".toCharArray()));
        assertFalse(session.isUnlocked());
        assertThrows(VaultLockedException.class, () -> session.getEntries());
    }

    @Test
    void unknownUsernameFailsUnlockWithTheSameError() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        session.lock();

        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock("someone-else", "master-password".toCharArray()));
        assertFalse(session.isUnlocked());
    }

    @Test
    void failedUnlockIsAudited() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        long ownerId = session.vaultUser().orElseThrow().userId();
        session.lock();

        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock(USERNAME, "wrong".toCharArray()));

        List<AuditEvent> events = new AuditLogDao(database.dataSource()).findByUserId(ownerId);
        assertTrue(events.stream().anyMatch(e -> e.eventType() == AuditEventType.UNLOCK_FAILED));
    }

    @Test
    void everyReadAndWriteRequiresAnUnlockedVault() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        session.lock();

        assertThrows(VaultLockedException.class, () -> session.getEntries());
        assertThrows(VaultLockedException.class, () -> session.getEntry(1L));
        assertThrows(VaultLockedException.class,
                () -> session.createEntry("Bank", "alice", "pw".toCharArray(), null,
                        Category.LOGIN));
        assertThrows(VaultLockedException.class,
                () -> session.updateEntry(1L, "Bank", "alice", "pw".toCharArray(), null,
                        Category.LOGIN));
        assertThrows(VaultLockedException.class, () -> session.deleteEntry(1L));
    }

    @Test
    void entryCrudRoundTripsAndSurvivesLockAndUnlock() throws Exception {
        char[] masterPassword = "master-password".toCharArray();
        session.createVault(USERNAME, masterPassword);

        DecryptedEntry created = session.createEntry("Bank of Example", "alice",
                "s3cret-password".toCharArray(), "notes here".toCharArray(), Category.LOGIN);

        DecryptedEntry read = session.getEntry(created.entryId()).orElseThrow();
        assertEquals("Bank of Example", read.serviceName());
        assertEquals("alice", read.username());
        assertArrayEquals("s3cret-password".toCharArray(), read.password());
        assertArrayEquals("notes here".toCharArray(), read.notes());
        assertEquals(Category.LOGIN, read.category());

        session.updateEntry(created.entryId(), "Bank of Example", "alice",
                "new-password".toCharArray(), null, Category.CARD);
        DecryptedEntry updated = session.getEntry(created.entryId()).orElseThrow();
        assertArrayEquals("new-password".toCharArray(), updated.password());
        assertEquals(Category.CARD, updated.category());
        assertEquals(null, updated.notes());

        session.lock();
        session.unlock(USERNAME, masterPassword);
        DecryptedEntry afterRelock = session.getEntry(created.entryId()).orElseThrow();
        assertArrayEquals("new-password".toCharArray(), afterRelock.password());
        assertEquals("Bank of Example", afterRelock.serviceName());

        session.deleteEntry(created.entryId());
        assertTrue(session.getEntries().isEmpty());
        assertFalse(session.getEntry(created.entryId()).isPresent());
    }

    @Test
    void createEntryUsesAddressableAadSoCiphertextsCannotBeSwapped() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry created = session.createEntry("Service", "bob", "pw".toCharArray(), null,
                Category.LOGIN);

        long ownerId = session.vaultUser().orElseThrow().userId();
        EncryptedEntry stored = new VaultEntryDao(database.dataSource())
                .findById(created.entryId()).orElseThrow();
        // Password ciphertext pasted over the username column: the stored row is now corrupted and
        // the next unlock must fail closed rather than return a swapped field.
        EncryptedEntry swapped = new EncryptedEntry(stored.entryId(), stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.passwordEnc(), stored.passwordIv(),
                stored.usernameEnc(), stored.usernameIv(),
                null, null, stored.category(), stored.createdAt(), stored.updatedAt(),
                stored.passwordChangedAt());
        assertTrue(new VaultEntryDao(database.dataSource()).update(ownerId, swapped, false));

        session.lock();
        assertThrows(VaultTamperedException.class, () -> session.unlock(USERNAME,
                "master-password".toCharArray()));
        assertFalse(session.isUnlocked());

        List<AuditEvent> events = new AuditLogDao(database.dataSource()).findByUserId(ownerId);
        assertTrue(events.stream().anyMatch(e -> e.eventType() == AuditEventType.TAMPER_DETECTED));
    }

    @Test
    void lockingWipesCachedSecretBuffers() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry created = session.createEntry("Service", "bob", "pw-secret".toCharArray(),
                "note-secret".toCharArray(), Category.NOTE);
        char[] passwordBuffer = created.password();
        char[] notesBuffer = created.notes();

        session.lock();

        assertArrayEquals(new char[passwordBuffer.length], passwordBuffer,
                "cached password characters must be zeroed on lock");
        assertArrayEquals(new char[notesBuffer.length], notesBuffer,
                "cached note characters must be zeroed on lock");
    }

    @Test
    void changeMasterPasswordKeepsEntriesAndInvalidatesTheOldPassword() throws Exception {
        char[] oldPassword = "old-master-password".toCharArray();
        char[] newPassword = "new-master-password".toCharArray();
        session.createVault(USERNAME, oldPassword);
        DecryptedEntry created = session.createEntry("Service", "bob", "entry-password".toCharArray(),
                null, Category.LOGIN);

        session.changeMasterPassword(oldPassword, newPassword);
        assertTrue(session.isUnlocked());

        session.lock();
        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock(USERNAME, oldPassword));
        session.unlock(USERNAME, newPassword);
        assertArrayEquals("entry-password".toCharArray(),
                session.getEntry(created.entryId()).orElseThrow().password());
    }

    @Test
    void changeMasterPasswordRejectsAWrongCurrentPassword() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());

        assertThrows(AuthenticationFailedException.class,
                () -> session.changeMasterPassword("wrong".toCharArray(),
                        "another".toCharArray()));
        assertTrue(session.isUnlocked(), "a rejected change must not lock the vault");
    }

    @Test
    void entriesFromAnotherUserAreInvisibleAndUnwritable() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        long ownerId = session.vaultUser().orElseThrow().userId();
        UserDao userDao = new UserDao(database.dataSource());
        VaultEntryDao entryDao = new VaultEntryDao(database.dataSource());
        User other = userDao.insert(row -> new User(row, "other-user", new byte[16],
                Argon2Params.DEFAULT.toStorageString(), new byte[48], new byte[12],
                Instant.now(), Instant.now()));
        long foreignEntryId = entryDao.insert(other.userId(), id -> new EncryptedEntry(id,
                other.userId(), new byte[24], new byte[12], new byte[24], new byte[12],
                new byte[24], new byte[12], null, null, Category.LOGIN, Instant.now(),
                Instant.now(), Instant.now())).entryId();

        assertTrue(session.getEntry(foreignEntryId).isEmpty());
        assertTrue(session.getEntries().stream()
                .noneMatch(entry -> entry.entryId() == foreignEntryId));
        assertThrows(IllegalArgumentException.class, () -> session.updateEntry(foreignEntryId,
                "Service", "bob", "pw".toCharArray(), null, Category.LOGIN));
        assertThrows(IllegalArgumentException.class,
                () -> session.deleteEntry(foreignEntryId));
        assertEquals(1, userDao.findByUsername(USERNAME).orElseThrow().userId() == ownerId ? 1 : 0);
    }

    @Test
    void creatingASecondVaultIsRejected() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());

        assertThrows(IllegalStateException.class,
                () -> session.createVault("another", "master-password".toCharArray()));
    }

    @Test
    void unlockOnAnAlreadyUnlockedSessionIsRejected() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());

        assertThrows(IllegalStateException.class,
                () -> session.unlock(USERNAME, "master-password".toCharArray()));
    }

    @Test
    void tamperedServiceNameFailsClosedWithoutPartialResults() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry created = session.createEntry("Bank", "alice", "pw".toCharArray(), null,
                Category.LOGIN);
        VaultEntryDao entryDao = new VaultEntryDao(database.dataSource());
        EncryptedEntry stored = entryDao.findById(created.entryId()).orElseThrow();
        byte[] tampered = stored.serviceNameEnc();
        tampered[0] ^= 0x01;
        entryDao.update(stored.userId(), new EncryptedEntry(stored.entryId(), stored.userId(),
                tampered, stored.serviceNameIv(), stored.usernameEnc(), stored.usernameIv(),
                stored.passwordEnc(), stored.passwordIv(), stored.notesEnc(), stored.notesIv(),
                stored.category(), stored.createdAt(), stored.updatedAt(),
                stored.passwordChangedAt()), false);

        session.lock();
        VaultTamperedException failure = assertThrows(VaultTamperedException.class,
                () -> session.unlock(USERNAME, "master-password".toCharArray()));

        assertFalse(session.isUnlocked());
        assertNotEquals(null, failure.getMessage());
    }

    @Test
    void emptyVaultUnlocksAndReturnsAnEmptyList() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        session.lock();
        session.unlock(USERNAME, "master-password".toCharArray());

        assertTrue(session.getEntries().isEmpty());
        assertEquals(0, session.getEntries().size());
    }

    @Test
    void closeLocksTheVault() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());

        session.close();

        assertFalse(session.isUnlocked());
    }

    @Test
    void masterPasswordChangeIsAuditedAndRekeyedMetadataIsPersisted() throws Exception {
        char[] oldPassword = "old-master".toCharArray();
        char[] newPassword = "new-master".toCharArray();
        session.createVault(USERNAME, oldPassword);
        User before = session.vaultUser().orElseThrow();

        session.changeMasterPassword(oldPassword, newPassword);

        User after = session.vaultUser().orElseThrow();
        assertEquals(before.userId(), after.userId());
        assertFalse(Arrays.equals(before.kdfSalt(), after.kdfSalt()));
        assertFalse(Arrays.equals(before.encryptedDek(), after.encryptedDek()));
        assertNotEquals(before.argon2Params(), after.argon2Params(),
                "password change upgrades to default parameters");
        List<AuditEvent> events = new AuditLogDao(database.dataSource())
                .findByUserId(after.userId());
        assertTrue(events.stream().anyMatch(
                e -> e.eventType() == AuditEventType.MASTER_PASSWORD_CHANGED));
    }

    @Test
    void auditEventsAreRecordedForTheFullLifecycle() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        long ownerId = session.vaultUser().orElseThrow().userId();
        DecryptedEntry created = session.createEntry("Service", "bob", "pw".toCharArray(), null,
                Category.LOGIN);
        session.updateEntry(created.entryId(), "Service", "bob", "pw2".toCharArray(), null,
                Category.LOGIN);
        session.deleteEntry(created.entryId());
        session.lock();

        List<AuditEventType> events = new AuditLogDao(database.dataSource())
                .findByUserId(ownerId).stream()
                .map(AuditEvent::eventType).toList();
        assertTrue(events.containsAll(List.of(AuditEventType.VAULT_CREATED,
                AuditEventType.CREATE_ENTRY, AuditEventType.UPDATE_ENTRY,
                AuditEventType.DELETE_ENTRY, AuditEventType.LOCK)));
    }

    @Test
    void passwordAgeMovesOnlyWhenThePasswordActuallyChanges() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry created = session.createEntry("Service", "bob", "pw".toCharArray(),
                null, Category.LOGIN);
        Instant originalAge = created.passwordChangedAt();

        DecryptedEntry notesEdited = session.updateEntry(created.entryId(), "Service", "bob",
                "pw".toCharArray(), "new notes".toCharArray(), Category.NOTE);
        assertEquals(originalAge, notesEdited.passwordChangedAt(),
                "editing notes must not reset the password age");

        setPasswordAge(created.entryId(), "2020-01-01 00:00:00");
        DecryptedEntry passwordEdited = session.updateEntry(created.entryId(), "Service", "bob",
                "new-pw".toCharArray(), "new notes".toCharArray(), Category.NOTE);

        assertTrue(passwordEdited.passwordChangedAt().isAfter(Instant.parse("2021-01-01T00:00:00Z")),
                "a password change must refresh the password age");
        session.lock();
        session.unlock(USERNAME, "master-password".toCharArray());
        assertTrue(session.getEntry(created.entryId()).orElseThrow().passwordChangedAt()
                .isAfter(Instant.parse("2021-01-01T00:00:00Z")));
    }

    private void setPasswordAge(long entryId, String utcText) throws SQLException {
        try (java.sql.Connection connection = database.dataSource().getConnection();
                java.sql.Statement statement = connection.createStatement()) {
            statement.execute("UPDATE vault_entries SET password_changed_at = '" + utcText
                    + "' WHERE entry_id = " + entryId);
        }
    }

    @Test
    void withUnlockedEntriesKeepsSecretsReadableAgainstAConcurrentLock() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        session.createEntry("Service", "bob", "real-pw".toCharArray(), null, Category.LOGIN);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean passwordIntact = new AtomicBoolean();

        Thread reader = new Thread(() -> {
            try {
                session.withUnlockedEntries(entries -> {
                    entered.countDown();
                    try {
                        assertTrue(release.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    passwordIntact.set(Arrays.equals("real-pw".toCharArray(),
                            entries.get(0).password()));
                    return null;
                });
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        reader.start();
        assertTrue(entered.await(5, TimeUnit.SECONDS));

        Thread locker = new Thread(session::lock);
        locker.start();
        release.countDown();
        reader.join(5000);
        locker.join(5000);

        assertTrue(passwordIntact.get(), "the reader must see real secrets, not wiped zeros");
        assertFalse(session.isUnlocked(), "the lock must run once the read finishes");
    }

    @Test
    void failedUnlocksSinceLastUnlockCountsAttemptsUntilASuccessfulUnlock() throws Exception {
        assertEquals(0, session.failedUnlocksSinceLastUnlock());
        session.createVault(USERNAME, "master-password".toCharArray());
        session.lock();

        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock(USERNAME, "wrong".toCharArray()));
        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock(USERNAME, "wrong-again".toCharArray()));
        assertEquals(2, session.failedUnlocksSinceLastUnlock());

        session.unlock(USERNAME, "master-password".toCharArray());
        assertEquals(0, session.failedUnlocksSinceLastUnlock());
    }

    @Test
    void categoryQueriesUseTheDaoLayerAndRequireAnUnlockedVault() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry login1 = session.createEntry("Bank", "alice", "pw1".toCharArray(), null,
                Category.LOGIN);
        session.createEntry("Cloud", "bob", "pw2".toCharArray(), null, Category.LOGIN);
        DecryptedEntry card = session.createEntry("Visa", "alice", "pw3".toCharArray(), null,
                Category.CARD);

        List<DecryptedEntry> logins = session.getEntriesByCategory(Category.LOGIN);
        assertEquals(2, logins.size());
        assertTrue(logins.stream().anyMatch(e -> e.entryId() == login1.entryId()));
        assertEquals(List.of(card.entryId()), session.getEntriesByCategory(Category.CARD).stream()
                .map(DecryptedEntry::entryId).toList());
        assertTrue(session.getEntriesByCategory(Category.NOTE).isEmpty());

        var counts = session.countEntriesByCategory();
        assertEquals(2L, counts.get(Category.LOGIN));
        assertEquals(1L, counts.get(Category.CARD));
        assertEquals(0L, counts.get(Category.API_KEY));
        assertEquals(0L, counts.get(Category.NOTE));

        session.lock();
        assertThrows(VaultLockedException.class,
                () -> session.getEntriesByCategory(Category.LOGIN));
        assertThrows(VaultLockedException.class, session::countEntriesByCategory);
    }

    @Test
    void recordSecretRevealWritesAnAuditEventAndRequiresAnUnlockedVault() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry entry = session.createEntry("Bank", "alice", "pw".toCharArray(), null,
                Category.LOGIN);
        long ownerId = session.vaultUser().orElseThrow().userId();

        session.recordSecretReveal(entry.entryId());

        List<AuditEvent> events = new AuditLogDao(database.dataSource()).findByUserId(ownerId);
        assertTrue(events.stream().anyMatch(e ->
                e.eventType() == AuditEventType.REVEAL_PASSWORD
                        && Long.valueOf(entry.entryId()).equals(e.entryId())));
        assertThrows(IllegalArgumentException.class,
                () -> session.recordSecretReveal(entry.entryId() + 999));

        session.lock();
        assertThrows(VaultLockedException.class,
                () -> session.recordSecretReveal(entry.entryId()));
    }

    @Test
    void recordSecretCopyWritesAnAuditEventAndRequiresAnUnlockedVault() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry entry = session.createEntry("Bank", "alice", "pw".toCharArray(), null,
                Category.LOGIN);
        long ownerId = session.vaultUser().orElseThrow().userId();

        session.recordSecretCopy(entry.entryId());

        List<AuditEvent> events = new AuditLogDao(database.dataSource()).findByUserId(ownerId);
        assertTrue(events.stream().anyMatch(e ->
                e.eventType() == AuditEventType.COPY_PASSWORD
                        && Long.valueOf(entry.entryId()).equals(e.entryId())));

        session.lock();
        assertThrows(VaultLockedException.class,
                () -> session.recordSecretCopy(entry.entryId()));
    }

    @Test
    void notesAreOptionalAndStoredAsNullColumns() throws Exception {
        session.createVault(USERNAME, "master-password".toCharArray());
        DecryptedEntry created = session.createEntry("Service", "bob", "pw".toCharArray(), null,
                Category.API_KEY);

        assertEquals(null, created.notes());
        session.lock();
        session.unlock(USERNAME, "master-password".toCharArray());
        assertEquals(null, session.getEntry(created.entryId()).orElseThrow().notes());
        assertEquals(Category.API_KEY,
                session.getEntry(created.entryId()).orElseThrow().category());
    }
}
