package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.Category;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import com.morgana.service.crypto.CryptoService;
import com.morgana.service.crypto.EncryptedPayload;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.LongFunction;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VaultEntryDaoTest {

    @TempDir
    Path tempDir;

    private TestDatabase database;
    private UserDao userDao;
    private VaultEntryDao entryDao;
    private long userId;

    @BeforeEach
    void setUp() throws SQLException {
        database = TestDatabase.create(tempDir);
        userDao = new UserDao(database.dataSource());
        entryDao = new VaultEntryDao(database.dataSource());
        userId = userDao.insert(newUser("alice")).userId();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void insertAndFindByIdRoundTripAllCiphertextBytes() throws SQLException {
        EncryptedEntry pending = newEntry(userId, Category.CARD, true);

        EncryptedEntry stored = entryDao.insert(userId, withId(pending));

        assertTrue(stored.entryId() > 0);
        EncryptedEntry found = entryDao.findById(stored.entryId()).orElseThrow();
        assertEquals(userId, found.userId());
        assertEquals(Category.CARD, found.category());
        assertArrayEquals(pending.serviceNameEnc(), found.serviceNameEnc());
        assertArrayEquals(pending.serviceNameIv(), found.serviceNameIv());
        assertArrayEquals(pending.usernameEnc(), found.usernameEnc());
        assertArrayEquals(pending.usernameIv(), found.usernameIv());
        assertArrayEquals(pending.passwordEnc(), found.passwordEnc());
        assertArrayEquals(pending.passwordIv(), found.passwordIv());
        assertArrayEquals(pending.notesEnc(), found.notesEnc());
        assertArrayEquals(pending.notesIv(), found.notesIv());
    }

    @Test
    void entryWithoutNotesKeepsNoteColumnsNull() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false)));

        EncryptedEntry found = entryDao.findById(stored.entryId()).orElseThrow();
        assertNull(found.notesEnc());
        assertNull(found.notesIv());
    }

    @Test
    void findByUserIdListsOnlyThatUsersEntriesInOrder() throws SQLException {
        long otherUserId = userDao.insert(newUser("bob")).userId();
        long first = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId();
        long second = entryDao.insert(userId,
                withId(newEntry(userId, Category.API_KEY, false))).entryId();
        entryDao.insert(otherUserId, withId(newEntry(otherUserId, Category.NOTE, false)));

        List<EncryptedEntry> entries = entryDao.findByUserId(userId);

        assertEquals(2, entries.size());
        assertEquals(first, entries.get(0).entryId());
        assertEquals(second, entries.get(1).entryId());
        assertTrue(entryDao.findByUserId(otherUserId + 1000).isEmpty());
    }

    @Test
    void updateRewritesCiphertextFieldsAndRefreshesTimestamp() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false)));
        byte[] newPassword = bytes(32, (byte) 42);
        byte[] newPasswordIv = bytes(12, (byte) 43);
        EncryptedEntry changed = new EncryptedEntry(stored.entryId(), stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.usernameEnc(), stored.usernameIv(),
                newPassword, newPasswordIv,
                null, null, Category.API_KEY, stored.createdAt(), Instant.now(), Instant.now());

        assertTrue(entryDao.update(userId, changed, true));

        EncryptedEntry reread = entryDao.findById(stored.entryId()).orElseThrow();
        assertArrayEquals(newPassword, reread.passwordEnc());
        assertArrayEquals(newPasswordIv, reread.passwordIv());
        assertEquals(Category.API_KEY, reread.category());
        assertArrayEquals(stored.serviceNameEnc(), reread.serviceNameEnc(),
                "untouched fields must stay as they were");
        assertFalse(entryDao.update(userId, new EncryptedEntry(stored.entryId() + 1000,
                stored.userId(), stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.usernameEnc(), stored.usernameIv(), newPassword, newPasswordIv,
                null, null, Category.API_KEY, stored.createdAt(), Instant.now(), Instant.now()),
                true));
    }

    @Test
    void passwordAgeMovesOnlyWhenThePasswordChanges() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false)));
        setPasswordAge(stored.entryId(), "2020-01-01 00:00:00");
        EncryptedEntry notesEdit = new EncryptedEntry(stored.entryId(), stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.usernameEnc(), stored.usernameIv(),
                stored.passwordEnc(), stored.passwordIv(),
                bytes(27, (byte) 7), bytes(12, (byte) 8),
                Category.NOTE, stored.createdAt(), Instant.now(), stored.passwordChangedAt());

        Instant before = entryDao.findById(stored.entryId()).orElseThrow().passwordChangedAt();

        assertTrue(entryDao.update(userId, notesEdit, false),
                "a notes-only edit must not reset password age");
        assertEquals(before, entryDao.findById(stored.entryId()).orElseThrow().passwordChangedAt(),
                "a notes-only edit must keep the stored password age");

        assertTrue(entryDao.update(userId, notesEdit, true));
        assertTrue(entryDao.findById(stored.entryId()).orElseThrow().passwordChangedAt()
                        .isAfter(before),
                "a real password change must refresh password age");
    }

    @Test
    void deleteByIdRemovesEntry() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.NOTE, false)));

        assertTrue(entryDao.deleteById(userId, stored.entryId()));

        assertTrue(entryDao.findById(stored.entryId()).isEmpty());
        assertFalse(entryDao.deleteById(userId, stored.entryId()));
    }

    @Test
    void unknownCategoryValueRaisesCheckedSqlException() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false)));
        try (java.sql.Connection connection = database.dataSource().getConnection();
                java.sql.Statement statement = connection.createStatement()) {
            // Bypass the CHECK constraint to simulate a tampered database file.
            statement.execute("PRAGMA ignore_check_constraints = ON");
            statement.executeUpdate("UPDATE vault_entries SET category = 'BOGUS' WHERE entry_id = "
                    + stored.entryId());
        }

        SQLException failure = assertThrows(SQLException.class,
                () -> entryDao.findById(stored.entryId()));
        assertTrue(failure.getMessage().contains("category"),
                "data-integrity error should name the column: " + failure.getMessage());
        assertThrows(SQLException.class, () -> entryDao.findByUserId(userId));
    }

    @Test
    void categoryFilterAndCountStayScopedToTheOwner() throws SQLException {
        long otherUserId = userDao.insert(newUser("bob")).userId();
        long login1 = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId();
        long card = entryDao.insert(userId,
                withId(newEntry(userId, Category.CARD, false))).entryId();
        long login2 = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId();
        entryDao.insert(otherUserId, withId(newEntry(otherUserId, Category.LOGIN, false)));

        List<EncryptedEntry> logins = entryDao.findByUserIdAndCategory(userId, Category.LOGIN);

        assertEquals(2, logins.size());
        assertEquals(login1, logins.get(0).entryId());
        assertEquals(login2, logins.get(1).entryId());
        assertEquals(card, entryDao.findByUserIdAndCategory(userId, Category.CARD).get(0)
                .entryId());
        assertTrue(entryDao.findByUserIdAndCategory(userId, Category.API_KEY).isEmpty());
        assertEquals(2, entryDao.countByUserIdAndCategory(userId, Category.LOGIN));
        assertEquals(1, entryDao.countByUserIdAndCategory(userId, Category.CARD));
        assertEquals(0, entryDao.countByUserIdAndCategory(userId, Category.NOTE));
        assertEquals(1, entryDao.countByUserIdAndCategory(otherUserId, Category.LOGIN));
        assertEquals(0, entryDao.countByUserIdAndCategory(otherUserId + 1000, Category.LOGIN));
        assertTrue(entryDao.findByUserIdAndCategory(otherUserId + 1000, Category.LOGIN).isEmpty());
    }

    @Test
    void updateOrDeleteWithTheWrongOwnerChangesNothing() throws SQLException {
        EncryptedEntry stored = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false)));
        EncryptedEntry changed = new EncryptedEntry(stored.entryId(), stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.usernameEnc(), stored.usernameIv(),
                bytes(32, (byte) 42), bytes(12, (byte) 43),
                null, null, Category.API_KEY, stored.createdAt(), Instant.now(), Instant.now());

        assertFalse(entryDao.update(userId + 999, changed, true));
        EncryptedEntry afterFailedUpdate = entryDao.findById(stored.entryId()).orElseThrow();
        assertEquals(Category.LOGIN, afterFailedUpdate.category());
        assertArrayEquals(stored.passwordEnc(), afterFailedUpdate.passwordEnc());

        assertFalse(entryDao.deleteById(userId + 999, stored.entryId()));
        assertTrue(entryDao.findById(stored.entryId()).isPresent());

        assertTrue(entryDao.deleteById(userId, stored.entryId()));
        assertTrue(entryDao.findById(stored.entryId()).isEmpty());
    }

    @Test
    void builderFailureWritesNothingAndConsumesNoId() throws SQLException {
        assertThrows(SQLException.class, () -> entryDao.insert(userId, id -> {
            throw new IllegalStateException("boom");
        }));

        assertTrue(entryDao.findByUserId(userId).isEmpty(), "no row may survive a failed builder");
        assertEquals(1, entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId(),
                "the failed insert must not consume an id");
    }

    @Test
    void reservedIdIsWrittenExplicitlyToTheRow() throws SQLException {
        long[] reserved = new long[1];

        EncryptedEntry stored = entryDao.insert(userId, id -> {
            reserved[0] = id;
            return withId(newEntry(userId, Category.LOGIN, false)).apply(id);
        });

        assertEquals(reserved[0], stored.entryId(),
                "the id reserved for encryption must be the id written to the row");
        assertEquals(reserved[0], entryDao.findById(stored.entryId()).orElseThrow().entryId());
    }

    @Test
    void deletedIdsAreNeverReused() throws SQLException {
        long first = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId();
        assertTrue(entryDao.deleteById(userId, first));

        long second = entryDao.insert(userId,
                withId(newEntry(userId, Category.LOGIN, false))).entryId();

        assertTrue(second > first, "AUTOINCREMENT ids must not be recycled after a delete");
    }

    @Test
    void entryEncryptedWithTheRealIdDecryptsAfterReopeningTheDatabase() throws Exception {
        Path file = tempDir.resolve("reopen.db");
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "hunter2-truly-secret".getBytes(StandardCharsets.UTF_8);
        long ownerId;
        long entryId;

        try (DatabaseConfig config = DatabaseConfig.forFile(file)) {
            new MigrationRunner(config.dataSource()).migrate();
            UserDao users = new UserDao(config.dataSource());
            VaultEntryDao entries = new VaultEntryDao(config.dataSource());
            ownerId = users.insert(newUser("reopen")).userId();

            EncryptedEntry stored = entries.insert(ownerId, id -> {
                try {
                    EncryptedPayload payload = CryptoService.encrypt(dek, plaintext, id,
                            "password_enc");
                    return new EncryptedEntry(id, ownerId,
                            payload.ciphertext(), payload.iv(),
                            payload.ciphertext(), payload.iv(),
                            payload.ciphertext(), payload.iv(),
                            null, null, Category.LOGIN, Instant.now(), Instant.now(),
                            Instant.now());
                } catch (GeneralSecurityException e) {
                    throw new IllegalStateException(e);
                }
            });
            entryId = stored.entryId();
        }

        try (DatabaseConfig reopened = DatabaseConfig.forFile(file)) {
            VaultEntryDao entries = new VaultEntryDao(reopened.dataSource());
            EncryptedEntry stored = entries.findById(entryId).orElseThrow();
            byte[] decrypted = CryptoService.decrypt(dek, stored.passwordEnc(),
                    stored.passwordIv(), entryId, "password_enc");
            assertArrayEquals(plaintext, decrypted);
        }
        CryptoService.wipe(dek);
    }

    private static EncryptedEntry newEntry(long userId, Category category, boolean withNotes) {
        Instant now = Instant.now();
        return new EncryptedEntry(0, userId,
                bytes(24, (byte) 1), bytes(12, (byte) 2),
                bytes(25, (byte) 3), bytes(12, (byte) 4),
                bytes(26, (byte) 5), bytes(12, (byte) 6),
                withNotes ? bytes(27, (byte) 7) : null,
                withNotes ? bytes(12, (byte) 8) : null,
                category, now, now, now);
    }

    private void setPasswordAge(long entryId, String utcText) throws SQLException {
        try (java.sql.Connection connection = database.dataSource().getConnection();
                java.sql.Statement statement = connection.createStatement()) {
            statement.execute("UPDATE vault_entries SET password_changed_at = '" + utcText
                    + "' WHERE entry_id = " + entryId);
        }
    }

    /** Builder that stamps the reserved id onto a template row (the DAO contract). */
    private static LongFunction<EncryptedEntry> withId(EncryptedEntry template) {
        return id -> new EncryptedEntry(id, template.userId(),
                template.serviceNameEnc(), template.serviceNameIv(),
                template.usernameEnc(), template.usernameIv(),
                template.passwordEnc(), template.passwordIv(),
                template.notesEnc(), template.notesIv(),
                template.category(), template.createdAt(), template.updatedAt(),
                template.passwordChangedAt());
    }

    private static User newUser(String username) {
        Instant now = Instant.now();
        return new User(0, username, bytes(16, (byte) 1), "v=19,m=65536,t=3,p=1",
                bytes(48, (byte) 2), bytes(12, (byte) 3), now, now);
    }

    private static byte[] bytes(int length, byte value) {
        byte[] buffer = new byte[length];
        Arrays.fill(buffer, value);
        return buffer;
    }
}
