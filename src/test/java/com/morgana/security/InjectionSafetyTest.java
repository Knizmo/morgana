package com.morgana.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.dao.UserDao;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * SQL-injection-shaped text is data, never SQL (#21): stored verbatim through the service layer,
 * surviving lock/unlock, with every table still intact.
 */
class InjectionSafetyTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final char[] MASTER_PASSWORD = "master-password".toCharArray();

    @TempDir
    Path tempDir;

    @Test
    void injectionStyleInputsAreStoredVerbatimAndTablesStayIntact() throws Exception {
        String injectionUser = "alice'; DROP TABLE users; --";
        String injectionService = "Bank'); DROP TABLE vault_entries; --";
        String injectionUsername = "admin' OR '1'='1' --";
        String injectionPassword = "pw'); DELETE FROM audit_logs; --";
        String injectionNotes = "note'; DELETE FROM vault_entries; --";

        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("injection.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault(injectionUser, MASTER_PASSWORD);

            UserDao userDao = new UserDao(database.dataSource());
            assertEquals(injectionUser, userDao.findByUsername(injectionUser).orElseThrow().username());

            DecryptedEntry created = session.createEntry(injectionService, injectionUsername,
                    injectionPassword.toCharArray(), injectionNotes.toCharArray(), Category.LOGIN);
            long entryId = created.entryId();
            session.lock();
            session.unlock(injectionUser, MASTER_PASSWORD);

            DecryptedEntry read = session.getEntry(entryId).orElseThrow();
            assertEquals(injectionService, read.serviceName());
            assertEquals(injectionUsername, read.username());
            assertArrayEquals(injectionPassword.toCharArray(), read.password());
            assertArrayEquals(injectionNotes.toCharArray(), read.notes());
            assertEquals(Category.LOGIN, read.category());

            assertTrue(tableExists(database, "users"));
            assertTrue(tableExists(database, "vault_entries"));
            assertTrue(tableExists(database, "audit_logs"));
            assertTrue(tableExists(database, "schema_version"));
            assertEquals(1, session.getEntries().size());
            session.close();
        }
    }

    @Test
    void injectionStyleTextInAuditLookupIsParameterized() throws Exception {
        String payload = "x'; DELETE FROM audit_logs; --";
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("audit.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", MASTER_PASSWORD);
            session.createEntry("Service", payload, "pw".toCharArray(), null, Category.LOGIN);
            session.close();

            // The username is stored encrypted, but reading it back through the service and
            // user lookup both use bound parameters.
            try (Connection connection = database.dataSource().getConnection();
                    PreparedStatement statement = connection.prepareStatement(
                            "SELECT COUNT(*) FROM users WHERE username = ?")) {
                statement.setString(1, payload);
                try (ResultSet resultSet = statement.executeQuery()) {
                    assertTrue(resultSet.next());
                    assertEquals(0, resultSet.getInt(1));
                }
            }
            assertTrue(tableExists(database, "audit_logs"));
            new UserDao(database.dataSource()).findByUsername(payload);
            assertTrue(tableExists(database, "users"));
        }
    }

    private static boolean tableExists(DatabaseConfig database, String table) throws SQLException {
        try (Connection connection = database.dataSource().getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")) {
            statement.setString(1, table);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() && resultSet.getInt(1) == 1;
            }
        }
    }
}