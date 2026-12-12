package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.User;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class UserDaoTest {

    @TempDir
    Path tempDir;

    private TestDatabase database;
    private UserDao userDao;

    @BeforeEach
    void setUp() throws SQLException {
        database = TestDatabase.create(tempDir);
        userDao = new UserDao(database.dataSource());
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void insertAndFindRoundTripCiphertextBytes() throws SQLException {
        User pending = newUser("alice");

        User stored = userDao.insert(pending);

        assertTrue(stored.userId() > 0, "database must assign a user id");
        assertNotNull(stored.createdAt());
        assertNotNull(stored.updatedAt());

        User found = userDao.findById(stored.userId()).orElseThrow();
        assertEquals("alice", found.username());
        assertEquals("v=19,m=65536,t=3,p=1", found.argon2Params());
        assertArrayEquals(pending.kdfSalt(), found.kdfSalt());
        assertArrayEquals(pending.encryptedDek(), found.encryptedDek());
        assertArrayEquals(pending.wrappedDekIv(), found.wrappedDekIv());

        Optional<User> byUsername = userDao.findByUsername("alice");
        assertTrue(byUsername.isPresent());
        assertEquals(stored.userId(), byUsername.orElseThrow().userId());
        assertTrue(userDao.findByUsername("nobody").isEmpty());
        assertTrue(userDao.findById(stored.userId() + 1000).isEmpty());
    }

    @Test
    void updateWrappedDekReplacesOnlyKeyMaterial() throws SQLException {
        User stored = userDao.insert(newUser("bob"));
        byte[] newSalt = bytes(16, (byte) 9);
        byte[] newDek = bytes(48, (byte) 10);
        byte[] newIv = bytes(12, (byte) 11);

        boolean updated = userDao.updateWrappedDek(stored.userId(), newSalt, "v=19,m=131072,t=4,p=1",
                newDek, newIv);

        assertTrue(updated);
        User reread = userDao.findById(stored.userId()).orElseThrow();
        assertArrayEquals(newSalt, reread.kdfSalt());
        assertArrayEquals(newDek, reread.encryptedDek());
        assertArrayEquals(newIv, reread.wrappedDekIv());
        assertEquals("v=19,m=131072,t=4,p=1", reread.argon2Params());
        assertEquals("bob", reread.username(), "username must be untouched");
        assertFalse(userDao.updateWrappedDek(stored.userId() + 1000, newSalt, "x", newDek, newIv));
    }

    @Test
    void deleteByIdRemovesUser() throws SQLException {
        User stored = userDao.insert(newUser("carol"));

        assertTrue(userDao.deleteById(stored.userId()));

        assertTrue(userDao.findById(stored.userId()).isEmpty());
        assertFalse(userDao.deleteById(stored.userId()), "second delete must report no row");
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
