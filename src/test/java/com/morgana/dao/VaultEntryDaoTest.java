package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.Category;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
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

        EncryptedEntry stored = entryDao.insert(pending);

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
        EncryptedEntry stored = entryDao.insert(newEntry(userId, Category.LOGIN, false));

        EncryptedEntry found = entryDao.findById(stored.entryId()).orElseThrow();
        assertNull(found.notesEnc());
        assertNull(found.notesIv());
    }

    @Test
    void findByUserIdListsOnlyThatUsersEntriesInOrder() throws SQLException {
        long otherUserId = userDao.insert(newUser("bob")).userId();
        long first = entryDao.insert(newEntry(userId, Category.LOGIN, false)).entryId();
        long second = entryDao.insert(newEntry(userId, Category.API_KEY, false)).entryId();
        entryDao.insert(newEntry(otherUserId, Category.NOTE, false));

        List<EncryptedEntry> entries = entryDao.findByUserId(userId);

        assertEquals(2, entries.size());
        assertEquals(first, entries.get(0).entryId());
        assertEquals(second, entries.get(1).entryId());
        assertTrue(entryDao.findByUserId(otherUserId + 1000).isEmpty());
    }

    @Test
    void updateRewritesCiphertextFieldsAndRefreshesTimestamp() throws SQLException {
        EncryptedEntry stored = entryDao.insert(newEntry(userId, Category.LOGIN, false));
        byte[] newPassword = bytes(32, (byte) 42);
        byte[] newPasswordIv = bytes(12, (byte) 43);
        EncryptedEntry changed = new EncryptedEntry(stored.entryId(), stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(),
                stored.usernameEnc(), stored.usernameIv(),
                newPassword, newPasswordIv,
                null, null, Category.API_KEY, stored.createdAt(), Instant.now());

        assertTrue(entryDao.update(changed));

        EncryptedEntry reread = entryDao.findById(stored.entryId()).orElseThrow();
        assertArrayEquals(newPassword, reread.passwordEnc());
        assertArrayEquals(newPasswordIv, reread.passwordIv());
        assertEquals(Category.API_KEY, reread.category());
        assertArrayEquals(stored.serviceNameEnc(), reread.serviceNameEnc(),
                "untouched fields must stay as they were");
        assertFalse(entryDao.update(new EncryptedEntry(stored.entryId() + 1000, stored.userId(),
                stored.serviceNameEnc(), stored.serviceNameIv(), stored.usernameEnc(),
                stored.usernameIv(), newPassword, newPasswordIv, null, null, Category.API_KEY,
                stored.createdAt(), Instant.now())));
    }

    @Test
    void deleteByIdRemovesEntry() throws SQLException {
        EncryptedEntry stored = entryDao.insert(newEntry(userId, Category.NOTE, false));

        assertTrue(entryDao.deleteById(stored.entryId()));

        assertTrue(entryDao.findById(stored.entryId()).isEmpty());
        assertFalse(entryDao.deleteById(stored.entryId()));
    }

    private static EncryptedEntry newEntry(long userId, Category category, boolean withNotes) {
        Instant now = Instant.now();
        return new EncryptedEntry(0, userId,
                bytes(24, (byte) 1), bytes(12, (byte) 2),
                bytes(25, (byte) 3), bytes(12, (byte) 4),
                bytes(26, (byte) 5), bytes(12, (byte) 6),
                withNotes ? bytes(27, (byte) 7) : null,
                withNotes ? bytes(12, (byte) 8) : null,
                category, now, now);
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
