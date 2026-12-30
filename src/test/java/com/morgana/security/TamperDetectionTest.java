package com.morgana.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.AuditLogDao;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.AuthenticationFailedException;
import com.morgana.service.session.VaultLockedException;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.service.session.VaultTamperedException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end tamper detection against the real SQLite file (#21).
 *
 * <p>Every attack modifies the database on disk after the vault is locked, exactly like an
 * attacker with a copy of the file, then reopens it and tries to unlock with the correct master
 * password.
 */
class TamperDetectionTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final String USERNAME = "alice";
    private static final char[] MASTER_PASSWORD = "master-password".toCharArray();

    @TempDir
    Path tempDir;

    @Test
    void flippingACiphertextByteIsDetectedOnUnlock() throws Exception {
        Path file = tempDir.resolve("ciphertext.db");
        long ownerId = createVaultWithOneEntry(file, "secret-pw");
        tamper(file, (connection) -> {
            byte[] original = readBytes(connection, "password_enc", 1);
            original[0] ^= 0x01;
            writeBytes(connection, "password_enc", 1, original);
        });

        assertTamperDetectedOnUnlock(file, ownerId);
    }

    @Test
    void flippingAnIvByteIsDetectedOnUnlock() throws Exception {
        Path file = tempDir.resolve("iv.db");
        long ownerId = createVaultWithOneEntry(file, "secret-pw");
        tamper(file, (connection) -> {
            byte[] original = readBytes(connection, "service_name_iv", 1);
            original[0] ^= 0x01;
            writeBytes(connection, "service_name_iv", 1, original);
        });

        assertTamperDetectedOnUnlock(file, ownerId);
    }

    @Test
    void swappingTwoFieldsInsideOneRowIsDetectedOnUnlock() throws Exception {
        Path file = tempDir.resolve("within-row-swap.db");
        long ownerId = createVaultWithOneEntry(file, "secret-pw");
        tamper(file, (connection) -> {
            byte[] password = readBytes(connection, "password_enc", 1);
            byte[] passwordIv = readBytes(connection, "password_iv", 1);
            // Copy the password ciphertext over the username column of the same row: both use a
            // valid key and IV, but the AAD field label no longer matches.
            writeBytes(connection, "username_enc", 1, password);
            writeBytes(connection, "username_iv", 1, passwordIv);
        });

        assertTamperDetectedOnUnlock(file, ownerId);
    }

    @Test
    void swappingCiphertextsBetweenRowsIsDetectedOnUnlock() throws Exception {
        Path file = tempDir.resolve("cross-row-swap.db");
        long ownerId;
        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault(USERNAME, MASTER_PASSWORD);
            session.createEntry("Bank", "alice", "secret-one".toCharArray(), null, Category.LOGIN);
            session.createEntry("Mail", "alice", "secret-two".toCharArray(), null, Category.LOGIN);
            ownerId = session.vaultUser().orElseThrow().userId();
            session.close();
        }
        tamper(file, (connection) -> {
            byte[] firstEnc = readBytes(connection, "password_enc", 1);
            byte[] firstIv = readBytes(connection, "password_iv", 1);
            byte[] secondEnc = readBytes(connection, "password_enc", 2);
            byte[] secondIv = readBytes(connection, "password_iv", 2);
            writeBytes(connection, "password_enc", 1, secondEnc);
            writeBytes(connection, "password_iv", 1, secondIv);
            writeBytes(connection, "password_enc", 2, firstEnc);
            writeBytes(connection, "password_iv", 2, firstIv);
        });

        assertTamperDetectedOnUnlock(file, ownerId);
    }

    @Test
    void tamperedArgon2ParametersAreRejectedBeforeDerivation() throws Exception {
        Path file = tempDir.resolve("kdf-params.db");
        long ownerId = createVaultWithOneEntry(file, "secret-pw");
        tamper(file, connection -> {
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE users SET argon2_params = 'v=19,m=999999999,t=3,p=1' WHERE user_id = 1")) {
                update.executeUpdate();
            }
        });

        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            assertThrows(VaultTamperedException.class,
                    () -> session.unlock(USERNAME, MASTER_PASSWORD));
            assertFalse(session.isUnlocked());
            assertTrue(hasTamperEvent(database, ownerId));
        }
    }

    @Test
    void tamperingTheWrappedDekLooksLikeWrongCredentialsButStaysLocked() throws Exception {
        Path file = tempDir.resolve("wrapped-dek.db");
        long ownerId = createVaultWithOneEntry(file, "secret-pw");
        tamper(file, connection -> {
            try (PreparedStatement select = connection.prepareStatement(
                    "SELECT encrypted_dek FROM users WHERE user_id = 1");
                    ResultSet resultSet = select.executeQuery()) {
                assertTrue(resultSet.next());
                byte[] wrapped = resultSet.getBytes(1);
                wrapped[0] ^= 0x01;
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE users SET encrypted_dek = ? WHERE user_id = 1")) {
                    update.setBytes(1, wrapped);
                    update.executeUpdate();
                }
            }
        });

        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            // A GCM tag failure on the wrapped DEK cannot be told apart from a wrong password.
            assertThrows(AuthenticationFailedException.class,
                    () -> session.unlock(USERNAME, MASTER_PASSWORD));
            assertFalse(session.isUnlocked());
            assertThrows(VaultLockedException.class, session::getEntries);
            assertTrue(new AuditLogDao(database.dataSource()).findByUserId(ownerId).stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.UNLOCK_FAILED));
        }
    }

    @Test
    void tamperedEntryIsNotReturnedAndVaultStaysLocked() throws Exception {
        Path file = tempDir.resolve("no-partial-plaintext.db");
        createVaultWithOneEntry(file, "secret-pw");
        tamper(file, connection -> {
            byte[] original = readBytes(connection, "password_enc", 1);
            original[0] ^= 0x01;
            writeBytes(connection, "password_enc", 1, original);
        });

        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            assertThrows(VaultTamperedException.class,
                    () -> session.unlock(USERNAME, MASTER_PASSWORD));
            assertFalse(session.isUnlocked());
            assertThrows(VaultLockedException.class, session::getEntries);
            assertThrows(VaultLockedException.class, () -> session.getEntry(1));
        }
    }

    // --- helpers ---------------------------------------------------------------------------

    private void assertTamperDetectedOnUnlock(Path file, long ownerId) throws Exception {
        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            assertThrows(VaultTamperedException.class,
                    () -> session.unlock(USERNAME, MASTER_PASSWORD));
            assertFalse(session.isUnlocked());
            assertThrows(VaultLockedException.class, session::getEntries);
            assertTrue(hasTamperEvent(database, ownerId),
                    "a TAMPER_DETECTED audit event must be recorded");
        }
    }

    private static boolean hasTamperEvent(DatabaseConfig database, long ownerId)
            throws SQLException {
        return new AuditLogDao(database.dataSource()).findByUserId(ownerId).stream()
                .anyMatch(e -> e.eventType() == AuditEventType.TAMPER_DETECTED);
    }

    private static long createVaultWithOneEntry(Path file, String password) throws Exception {
        try (DatabaseConfig database = open(file)) {
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault(USERNAME, MASTER_PASSWORD);
            session.createEntry("Bank of Example", "alice-user", password.toCharArray(),
                    "note".toCharArray(), Category.LOGIN);
            long ownerId = session.vaultUser().orElseThrow().userId();
            session.close();
            return ownerId;
        }
    }

    private static DatabaseConfig open(Path file) throws SQLException {
        DatabaseConfig database = DatabaseConfig.forFile(file);
        new MigrationRunner(database.dataSource()).migrate();
        return database;
    }

    @FunctionalInterface
    private interface Tamper {
        void apply(Connection connection) throws SQLException;
    }

    private static void tamper(Path file, Tamper action) throws SQLException {
        try (DatabaseConfig database = DatabaseConfig.forFile(file);
                Connection connection = database.dataSource().getConnection()) {
            action.apply(connection);
        }
    }

    private static byte[] readBytes(Connection connection, String column, long entryId)
            throws SQLException {
        try (PreparedStatement select = connection.prepareStatement(
                "SELECT " + column + " FROM vault_entries WHERE entry_id = ?")) {
            select.setLong(1, entryId);
            try (ResultSet resultSet = select.executeQuery()) {
                assertTrue(resultSet.next());
                return resultSet.getBytes(1);
            }
        }
    }

    private static void writeBytes(Connection connection, String column, long entryId,
            byte[] value) throws SQLException {
        try (PreparedStatement update = connection.prepareStatement(
                "UPDATE vault_entries SET " + column + " = ? WHERE entry_id = ?")) {
            update.setBytes(1, value);
            update.setLong(2, entryId);
            update.executeUpdate();
        }
    }
}