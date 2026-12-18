package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Verifies the frozen v1 schema, the HikariCP pool configuration and the migration runner against
 * a throwaway SQLite file.
 */
class DatabaseSchemaTest {

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private MigrationRunner runner;

    @BeforeEach
    void setUp() throws SQLException {
        database = DatabaseConfig.forFile(tempDir.resolve("morgana-test.db"));
        runner = new MigrationRunner(database.dataSource());
        runner.migrate();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void foreignKeysAndWriteAheadLoggingAreActive() throws SQLException {
        try (Connection connection = database.getConnection()) {
            assertEquals(1, pragmaInt(connection, "PRAGMA foreign_keys"),
                    "foreign_keys must be ON for every pooled connection");
            assertEquals("wal", pragmaString(connection, "PRAGMA journal_mode").toLowerCase(),
                    "journal_mode must be WAL");
        }
    }

    @Test
    void v1TablesExistWithExactlyTheExpectedColumns() throws SQLException {
        try (Connection connection = database.getConnection()) {
            Set<String> tables = tableNames(connection);
            assertTrue(tables.containsAll(List.of("users", "vault_entries", "audit_logs",
                    "schema_version")), "missing tables, found: " + tables);

            assertEquals(List.of(
                    "user_id", "username", "kdf_salt", "argon2_params", "encrypted_dek",
                    "wrapped_dek_iv", "created_at", "updated_at"),
                    columnsOf(connection, "users"));

            List<String> vaultColumns = columnsOf(connection, "vault_entries");
            assertEquals(List.of(
                    "entry_id", "user_id", "service_name_enc", "service_name_iv",
                    "username_enc", "username_iv", "password_enc", "password_iv",
                    "notes_enc", "notes_iv", "category", "created_at", "updated_at",
                    "password_changed_at"),
                    vaultColumns);
            // One dedicated IV column per ciphertext field — never a single shared IV.
            assertTrue(vaultColumns.containsAll(List.of(
                    "service_name_iv", "username_iv", "password_iv", "notes_iv")));

            assertEquals(List.of(
                    "log_id", "user_id", "event_type", "risk_score", "entry_id", "created_at"),
                    columnsOf(connection, "audit_logs"));
            assertEquals(List.of("version", "script_name", "applied_at"),
                    columnsOf(connection, "schema_version"));
        }
    }

    @Test
    void droppedCryptoColumnsAreAbsent() throws SQLException {
        try (Connection connection = database.getConnection()) {
            assertFalse(columnsOf(connection, "users").contains("verifier_hash"),
                    "verifier_hash must not exist (Decision 2)");
            assertFalse(columnsOf(connection, "vault_entries").contains("blind_pwd_hmac"),
                    "blind_pwd_hmac must not exist (Decision 3)");
        }
    }

    @Test
    void migrationIsIdempotent() throws SQLException {
        assertEquals(List.of(1, 2), runner.appliedVersions(),
                "V1 and V2 must each be recorded once");

        int appliedAgain = runner.migrate();

        assertEquals(0, appliedAgain, "second run must apply no scripts");
        assertEquals(List.of(1, 2), runner.appliedVersions(),
                "schema_version must stay intact");
    }

    @Test
    void deletingUserCascadesToEntriesAndAuditLogs() throws SQLException {
        try (Connection connection = database.getConnection()) {
            long userId = insertUser(connection);
            long entryId = insertEntry(connection, userId);
            insertAuditLog(connection, userId, entryId);

            assertEquals(1, countEntries(connection, userId));
            assertEquals(1, countAuditLogs(connection, userId));

            try (PreparedStatement delete = connection.prepareStatement(
                    "DELETE FROM users WHERE user_id = ?")) {
                delete.setLong(1, userId);
                delete.executeUpdate();
            }

            assertEquals(0, countEntries(connection, userId), "ON DELETE CASCADE must remove entries");
            assertEquals(0, countAuditLogs(connection, userId), "ON DELETE CASCADE must remove logs");
        }
    }

    @Test
    void deletingEntrySetsAuditLogEntryIdToNull() throws SQLException {
        try (Connection connection = database.getConnection()) {
            long userId = insertUser(connection);
            long entryId = insertEntry(connection, userId);
            insertAuditLog(connection, userId, entryId);

            try (PreparedStatement delete = connection.prepareStatement(
                    "DELETE FROM vault_entries WHERE entry_id = ?")) {
                delete.setLong(1, entryId);
                delete.executeUpdate();
            }

            try (Statement statement = connection.createStatement();
                    ResultSet resultSet = statement.executeQuery(
                            "SELECT entry_id FROM audit_logs WHERE user_id = " + userId)) {
                assertTrue(resultSet.next(), "audit log must survive entry deletion");
                resultSet.getLong(1);
                assertTrue(resultSet.wasNull(), "entry_id must be set to NULL");
            }
        }
    }

    // --- helpers ---------------------------------------------------------------------------

    private static long insertUser(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO users (username, kdf_salt, argon2_params, encrypted_dek, wrapped_dek_iv)
                VALUES (?, randomblob(16), ?, randomblob(48), randomblob(12))
                """, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, "local-user");
            statement.setString(2, "v=19,m=65536,t=3,p=1");
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                assertTrue(keys.next(), "inserted user must have an id");
                return keys.getLong(1);
            }
        }
    }

    private static long insertEntry(Connection connection, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                    username_enc, username_iv, password_enc, password_iv,
                    notes_enc, notes_iv, category)
                VALUES (?, randomblob(32), randomblob(12), randomblob(32), randomblob(12),
                    randomblob(32), randomblob(12), randomblob(32), randomblob(12), 'LOGIN')
                """, Statement.RETURN_GENERATED_KEYS)) {
            statement.setLong(1, userId);
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                assertTrue(keys.next(), "inserted entry must have an id");
                return keys.getLong(1);
            }
        }
    }

    private static void insertAuditLog(Connection connection, long userId, long entryId)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO audit_logs (user_id, event_type, risk_score, entry_id)
                VALUES (?, 'CREATE_ENTRY', 42, ?)
                """)) {
            statement.setLong(1, userId);
            statement.setLong(2, entryId);
            statement.executeUpdate();
        }
    }

    private static Set<String> tableNames(Connection connection) throws SQLException {
        Set<String> tables = new HashSet<>();
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery("""
                        SELECT name FROM sqlite_master
                        WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                        """)) {
            while (resultSet.next()) {
                tables.add(resultSet.getString(1));
            }
        }
        return tables;
    }

    private static List<String> columnsOf(Connection connection, String table) throws SQLException {
        List<String> columns = new ArrayList<>();
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(
                        "PRAGMA table_info(" + table + ")")) {
            while (resultSet.next()) {
                columns.add(resultSet.getString("name"));
            }
        }
        return columns;
    }

    private static long countEntries(Connection connection, long userId) throws SQLException {
        return countRows(connection, "SELECT COUNT(*) FROM vault_entries WHERE user_id = " + userId);
    }

    private static long countAuditLogs(Connection connection, long userId) throws SQLException {
        return countRows(connection, "SELECT COUNT(*) FROM audit_logs WHERE user_id = " + userId);
    }

    private static long countRows(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(sql)) {
            return resultSet.next() ? resultSet.getLong(1) : -1;
        }
    }

    private static int pragmaInt(Connection connection, String pragma) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(pragma)) {
            return resultSet.next() ? resultSet.getInt(1) : Integer.MIN_VALUE;
        }
    }

    private static String pragmaString(Connection connection, String pragma) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(pragma)) {
            return resultSet.next() ? resultSet.getString(1) : null;
        }
    }
}
