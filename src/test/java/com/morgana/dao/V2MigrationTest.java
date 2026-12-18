package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * V2 migration (#34): applied on top of a populated V1 database, backfill, username rules, and the
 * trigger-aware script splitter.
 */
class V2MigrationTest {

    @TempDir
    Path tempDir;

    private DatabaseConfig database;

    @BeforeEach
    void setUp() throws Exception {
        database = DatabaseConfig.forFile(tempDir.resolve("v1-to-v2.db"));
        applyV1Only();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void migratingAV1DatabaseWithDataBackfillsPasswordAge() throws Exception {
        insertRawEntry("2026-01-02 03:04:05");

        int applied = new MigrationRunner(database.dataSource()).migrate();

        assertEquals(1, applied, "only V2 is pending");
        assertEquals(List.of(1, 2), new MigrationRunner(database.dataSource()).appliedVersions());
        try (Connection connection = database.getConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery("""
                        SELECT password_changed_at, updated_at FROM vault_entries
                        """)) {
            assertTrue(resultSet.next());
            assertEquals(resultSet.getString("updated_at"), resultSet.getString("password_changed_at"),
                    "existing rows must be backfilled from updated_at");
        }
    }

    @Test
    void entriesInsertedWithoutTheColumnStillGetAPasswordAge() throws Exception {
        new MigrationRunner(database.dataSource()).migrate();
        insertRawUser("insert-user");
        try (Connection connection = database.getConnection();
                Statement statement = connection.createStatement()) {
            statement.execute("""
                    INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                        username_enc, username_iv, password_enc, password_iv, category)
                    VALUES (1, randomblob(24), randomblob(12), randomblob(24), randomblob(12),
                        randomblob(24), randomblob(12), 'LOGIN')
                    """);
        }
        try (Connection connection = database.getConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(
                        "SELECT password_changed_at FROM vault_entries")) {
            assertTrue(resultSet.next());
            assertTrue(resultSet.getString(1) != null,
                    "the V2 trigger must fill password_changed_at for raw inserts");
        }
    }

    @Test
    void migratingTwiceAppliesNothingMore() throws Exception {
        assertEquals(1, new MigrationRunner(database.dataSource()).migrate());
        assertEquals(0, new MigrationRunner(database.dataSource()).migrate());
        assertEquals(List.of(1, 2), new MigrationRunner(database.dataSource()).appliedVersions());
    }

    @Test
    void caseInsensitiveDuplicateUsernamesAreRejected() throws Exception {
        new MigrationRunner(database.dataSource()).migrate();
        insertRawUser("Alice");

        SQLException failure = assertThrows(SQLException.class, () -> insertRawUser("alice"));
        assertTrue(failure.getMessage().toLowerCase().contains("unique"),
                "case-insensitive duplicates must violate uniqueness: " + failure.getMessage());
    }

    @Test
    void blankUsernamesAreRejectedByTheTrigger() throws Exception {
        new MigrationRunner(database.dataSource()).migrate();

        SQLException failure = assertThrows(SQLException.class, () -> insertRawUser("   "));
        assertTrue(failure.getMessage().toLowerCase().contains("blank"),
                "blank usernames must be rejected: " + failure.getMessage());
    }

    @Test
    void splitterKeepsTriggerBodiesWholeAndSplitsStatements() {
        String script = """
                CREATE TRIGGER t BEFORE INSERT ON x
                WHEN length(trim(NEW.name)) = 0
                BEGIN
                    SELECT RAISE(ABORT, 'name must not be blank');
                END;
                CREATE INDEX i ON x (name);
                """;

        List<String> statements = MigrationRunner.splitStatements(script);

        assertEquals(2, statements.size(), "trigger body must not be split: " + statements);
        assertTrue(statements.get(0).contains("RAISE(ABORT"));
        assertTrue(statements.get(0).strip().endsWith("END"));
        assertEquals("CREATE INDEX i ON x (name)", statements.get(1));
    }

    @Test
    void splitterDoesNotSplitOnSemicolonsInsideStringLiterals() {
        List<String> statements = MigrationRunner.splitStatements(
                "INSERT INTO t VALUES ('a;b'); SELECT 1;");

        assertEquals(List.of("INSERT INTO t VALUES ('a;b')", "SELECT 1"), statements);
    }

    // --- helpers ---------------------------------------------------------------------------

    private void applyV1Only() throws Exception {
        String v1;
        try (InputStream input = getClass().getClassLoader()
                .getResourceAsStream("db/migration/V1__init.sql")) {
            assertTrue(input != null, "V1 migration resource not found");
            v1 = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        try (Connection connection = database.getConnection()) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                for (String sql : MigrationRunner.splitStatements(v1)) {
                    statement.execute(sql);
                }
                statement.execute("""
                        CREATE TABLE IF NOT EXISTS schema_version (
                            version INTEGER PRIMARY KEY,
                            script_name TEXT NOT NULL,
                            applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)
                        """);
                statement.execute(
                        "INSERT INTO schema_version (version, script_name) VALUES (1, 'V1__init.sql')");
            }
            connection.commit();
        }
    }

    private void insertRawUser(String username) throws SQLException {
        try (Connection connection = database.getConnection();
                PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO users (username, kdf_salt, argon2_params, encrypted_dek,
                            wrapped_dek_iv)
                        VALUES (?, randomblob(16), 'v=19,m=65536,t=3,p=1', randomblob(48),
                            randomblob(12))
                        """)) {
            statement.setString(1, username);
            statement.executeUpdate();
        }
    }

    private void insertRawEntry(String updatedAt) throws SQLException {
        insertRawUser("legacy-user");
        try (Connection connection = database.getConnection();
                PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                            username_enc, username_iv, password_enc, password_iv,
                            category, created_at, updated_at)
                        VALUES (1, randomblob(24), randomblob(12), randomblob(24), randomblob(12),
                            randomblob(24), randomblob(12), 'LOGIN', ?, ?)
                        """)) {
            statement.setString(1, updatedAt);
            statement.setString(2, updatedAt);
            statement.executeUpdate();
        }
    }
}
