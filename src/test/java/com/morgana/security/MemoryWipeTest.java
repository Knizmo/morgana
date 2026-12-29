package com.morgana.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.AutoLockService;
import com.morgana.service.session.VaultLockedException;
import com.morgana.service.session.VaultSessionManager;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Verifies that key and password buffers Morgana owns are actually zeroed on lock, timeout and
 * close (#21).
 */
class MemoryWipeTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);

    @TempDir
    Path tempDir;

    @Test
    void lockZerosDekAndCachedPasswordsAndClearsTheCache() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("wipe.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank", "alice-user", "secret-pw".toCharArray(),
                    "secret-note".toCharArray(), Category.LOGIN);
            DecryptedEntry cached = session.getEntries().get(0);
            char[] passwordRef = cached.password();
            char[] notesRef = cached.notes();
            byte[] dekRef = dek(session);
            assertFalse(isAllZero(dekRef), "DEK should be present while unlocked");
            assertFalse(isAllZero(passwordRef));

            session.lock();

            assertArrayEquals(new byte[32], dekRef, "the DEK must be zeroed on lock");
            assertArrayEquals(new char[passwordRef.length], passwordRef,
                    "cached password chars must be zeroed on lock");
            assertArrayEquals(new char[notesRef.length], notesRef,
                    "cached note chars must be zeroed on lock");
            assertNull(dek(session), "the session must drop its DEK reference");
            assertTrue(decryptedEntries(session).isEmpty(),
                    "the decrypted cache must be cleared on lock");
            assertFalse(session.isUnlocked());
            assertThrows(VaultLockedException.class, session::getEntries);
        }
    }

    @Test
    void inactivityTimeoutZerosKeyAndSecrets() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("timeout.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank", "alice-user", "secret-pw".toCharArray(), null,
                    Category.LOGIN);
            DecryptedEntry cached = session.getEntries().get(0);
            char[] passwordRef = cached.password();
            byte[] dekRef = dek(session);
            MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
            AutoLockService autoLock = new AutoLockService(session, clock, Duration.ofMinutes(2));

            clock.advance(Duration.ofMinutes(2));
            assertTrue(autoLock.tick());

            assertFalse(session.isUnlocked());
            assertArrayEquals(new byte[32], dekRef);
            assertArrayEquals(new char[passwordRef.length], passwordRef);
            autoLock.close();
        }
    }

    @Test
    void closeZerosKeyAndSecrets() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("close.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank", "alice-user", "secret-pw".toCharArray(), null,
                    Category.LOGIN);
            DecryptedEntry cached = session.getEntries().get(0);
            char[] passwordRef = cached.password();
            byte[] dekRef = dek(session);

            session.close();

            assertFalse(session.isUnlocked());
            assertArrayEquals(new byte[32], dekRef);
            assertArrayEquals(new char[passwordRef.length], passwordRef);
        }
    }

    @Test
    void callerOwnedPasswordIsNotModifiedByTheService() throws Exception {
        // The caller owns its input array and zeroes it after use (documented contract), so the
        // session service must not silently change it.
        char[] masterPassword = "master-password".toCharArray();
        char[] copy = masterPassword.clone();
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("caller.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", masterPassword);
            session.lock();
            session.unlock("alice", masterPassword);
            session.close();
            assertArrayEquals(copy, masterPassword);
        }
    }

    // --- reflection helpers for the private session state -------------------------------

    private static byte[] dek(VaultSessionManager session) throws Exception {
        Field field = VaultSessionManager.class.getDeclaredField("dek");
        field.setAccessible(true);
        return (byte[]) field.get(session);
    }

    private static boolean isAllZero(byte[] values) {
        for (byte value : values) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllZero(char[] values) {
        for (char value : values) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    private static Map<Long, DecryptedEntry> decryptedEntries(VaultSessionManager session)
            throws Exception {
        Field field = VaultSessionManager.class.getDeclaredField("decryptedEntries");
        field.setAccessible(true);
        return (Map<Long, DecryptedEntry>) field.get(session);
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        private MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}