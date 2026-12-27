package com.morgana.service.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.AuditLogDao;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.dao.UserDao;
import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.User;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditServiceTest {

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private AuditService auditService;
    private AuditLogDao auditLogDao;
    private UserDao userDao;
    private long userId;

    @BeforeEach
    void setUp() throws SQLException {
        database = DatabaseConfig.forFile(tempDir.resolve("audit-service.db"));
        new MigrationRunner(database.dataSource()).migrate();
        auditService = new AuditService(database.dataSource());
        auditLogDao = new AuditLogDao(database.dataSource());
        userDao = new UserDao(database.dataSource());
        userId = userDao.insert(newUser("alice")).userId();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void recordsEveryEventTypeAndOnlyEnumNamesReachTheDatabase() throws SQLException {
        for (AuditEventType type : AuditEventType.values()) {
            AuditEvent stored = auditService.recordEvent(userId, type);
            assertEquals(type, stored.eventType());
        }

        List<AuditEvent> events = auditService.allEvents(userId);
        assertEquals(AuditEventType.values().length, events.size());
        for (AuditEventType type : AuditEventType.values()) {
            assertTrue(events.stream().anyMatch(e -> e.eventType() == type),
                    "missing recorded event type " + type);
        }

        try (Connection connection = database.dataSource().getConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(
                        "SELECT event_type FROM audit_logs")) {
            while (resultSet.next()) {
                String raw = resultSet.getString(1);
                assertEquals(raw, AuditEventType.valueOf(raw).name(),
                        "stored event_type must come from the enum");
            }
        }
    }

    @Test
    void recordsRiskScoreSnapshotWhenAnAuditRunCompletes() throws SQLException {
        AuditEvent stored = auditService.recordAuditRun(userId, 87);

        assertEquals(AuditEventType.AUDIT_RUN, stored.eventType());
        assertEquals(87, stored.riskScore());
        assertNull(stored.entryId());
        AuditEvent reread = auditService.recentEvents(userId, 1).get(0);
        assertEquals(87, reread.riskScore());
        assertEquals(AuditEventType.AUDIT_RUN, reread.eventType());
    }

    @Test
    void recordEventCarriesOptionalEntryAndRiskScore() throws SQLException {
        long entryId = insertRawEntry(userId);

        AuditEvent stored = auditService.recordEvent(userId, AuditEventType.CREATE_ENTRY, entryId,
                12);

        assertEquals(AuditEventType.CREATE_ENTRY, stored.eventType());
        assertEquals(entryId, stored.entryId());
        assertEquals(12, stored.riskScore());
        assertNull(auditService.recordEvent(userId, AuditEventType.LOCK).riskScore());
    }

    @Test
    void recentEventsAreNewestFirstAndRespectTheLimit() throws SQLException {
        auditService.recordEvent(userId, AuditEventType.UNLOCK);
        auditService.recordEvent(userId, AuditEventType.CREATE_ENTRY);
        auditService.recordEvent(userId, AuditEventType.LOCK);

        List<AuditEvent> recent = auditService.recentEvents(userId, 2);

        assertEquals(2, recent.size());
        assertEquals(AuditEventType.LOCK, recent.get(0).eventType());
        assertEquals(AuditEventType.CREATE_ENTRY, recent.get(1).eventType());
        assertTrue(auditService.recentEvents(userId, 0).isEmpty());
        assertEquals(3, auditService.allEvents(userId).size());
    }

    @Test
    void queriesAreScopedToTheUser() throws SQLException {
        long otherUser = userDao.insert(newUser("bob")).userId();
        auditService.recordEvent(userId, AuditEventType.UNLOCK);
        auditService.recordEvent(otherUser, AuditEventType.LOCK);

        assertEquals(1, auditService.allEvents(userId).size());
        assertEquals(AuditEventType.UNLOCK, auditService.allEvents(userId).get(0).eventType());
        assertEquals(1, auditService.recentEvents(otherUser, 10).size());
        assertTrue(auditService.allEvents(userId + 1000).isEmpty());
        assertEquals(0, auditService.countFailedUnlocksSinceLastUnlock(userId + 1000));
    }

    @Test
    void countsFailedUnlocksSinceTheLastSuccessfulUnlock() throws SQLException {
        assertEquals(0, auditService.countFailedUnlocksSinceLastUnlock(userId));

        auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED);
        auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED);
        assertEquals(2, auditService.countFailedUnlocksSinceLastUnlock(userId));

        auditService.recordEvent(userId, AuditEventType.UNLOCK);
        assertEquals(0, auditService.countFailedUnlocksSinceLastUnlock(userId));

        auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED);
        auditService.recordEvent(userId, AuditEventType.LOCK);
        auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED);
        assertEquals(2, auditService.countFailedUnlocksSinceLastUnlock(userId),
                "unrelated events must not reset the failed-unlock counter");

        auditService.recordEvent(userId, AuditEventType.UNLOCK);
        assertEquals(0, auditService.countFailedUnlocksSinceLastUnlock(userId));

        // A user whose vault was never unlocked successfully: all attempts count.
        long neverUnlocked = userDao.insert(newUser("carol")).userId();
        auditService.recordEvent(neverUnlocked, AuditEventType.UNLOCK_FAILED);
        auditService.recordEvent(neverUnlocked, AuditEventType.UNLOCK_FAILED);
        auditService.recordEvent(neverUnlocked, AuditEventType.UNLOCK_FAILED);
        assertEquals(3, auditService.countFailedUnlocksSinceLastUnlock(neverUnlocked));
    }

    @Test
    void failedUnlockCountUsesInsertionOrderWhenTheClockMovesBack() throws SQLException {
        long beforeUnlock = auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED).logId();
        long unlock = auditService.recordEvent(userId, AuditEventType.UNLOCK).logId();
        long afterUnlock1 = auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED).logId();
        long afterUnlock2 = auditService.recordEvent(userId, AuditEventType.UNLOCK_FAILED).logId();
        // Simulate the clock moving backwards for the later events: created_at now sorts them
        // before the successful unlock, but log_id insertion order is still 1..4.
        try (Connection connection = database.dataSource().getConnection();
                Statement statement = connection.createStatement()) {
            statement.executeUpdate("UPDATE audit_logs SET created_at = '2026-01-01 10:00:00' "
                    + "WHERE log_id = " + beforeUnlock);
            statement.executeUpdate("UPDATE audit_logs SET created_at = '2026-01-01 10:01:00' "
                    + "WHERE log_id = " + unlock);
            statement.executeUpdate("UPDATE audit_logs SET created_at = '2026-01-01 09:00:00' "
                    + "WHERE log_id = " + afterUnlock1);
            statement.executeUpdate("UPDATE audit_logs SET created_at = '2026-01-01 09:01:00' "
                    + "WHERE log_id = " + afterUnlock2);
        }

        assertEquals(2, auditService.countFailedUnlocksSinceLastUnlock(userId));
    }

    @Test
    void auditLogNeverContainsSecretsOrPlaintextServiceNames() throws Exception {
        // The shared fixture created a plain user row; start from an empty database for a vault.
        userDao.deleteById(userId);
        VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                new Argon2Params(8192, 1, 1, 32));
        try {
            session.createVault("local-user", "master-password".toCharArray());
            long ownerId = session.vaultUser().orElseThrow().userId();
            session.createEntry("Very Secret Bank", "alice-username",
                    "p@ssw0rd-very-secret".toCharArray(), "secret-note-text".toCharArray(),
                    Category.LOGIN);
            session.lock();

            List<AuditEvent> events = auditService.allEvents(ownerId);
            assertFalse(events.isEmpty());
            assertTrue(events.stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.VAULT_CREATED));
            assertTrue(events.stream()
                    .anyMatch(e -> e.eventType() == AuditEventType.CREATE_ENTRY));
            assertTrue(events.stream().anyMatch(e -> e.eventType() == AuditEventType.LOCK));

            try (Connection connection = database.dataSource().getConnection();
                    Statement statement = connection.createStatement();
                    ResultSet resultSet = statement.executeQuery("SELECT * FROM audit_logs")) {
                int columns = resultSet.getMetaData().getColumnCount();
                while (resultSet.next()) {
                    for (int column = 1; column <= columns; column++) {
                        String value = resultSet.getString(column);
                        if (value == null) {
                            continue;
                        }
                        for (String secret : List.of("Very Secret Bank", "alice-username",
                                "p@ssw0rd-very-secret", "secret-note-text", "master-password")) {
                            assertFalse(value.contains(secret),
                                    "audit_logs leaked '" + secret + "' in " + value);
                        }
                    }
                }
            }
        } finally {
            session.close();
        }
    }

    private long insertRawEntry(long ownerId) throws SQLException {
        try (Connection connection = database.dataSource().getConnection();
                Statement statement = connection.createStatement()) {
            statement.execute("""
                    INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                        username_enc, username_iv, password_enc, password_iv, category)
                    VALUES (%d, randomblob(24), randomblob(12), randomblob(24), randomblob(12),
                        randomblob(24), randomblob(12), 'LOGIN')
                    """.formatted(ownerId));
            try (ResultSet keys = statement.executeQuery("SELECT last_insert_rowid()")) {
                return keys.next() ? keys.getLong(1) : -1;
            }
        }
    }

    private static User newUser(String username) {
        Instant now = Instant.now();
        byte[] salt = new byte[16];
        Arrays.fill(salt, (byte) 1);
        byte[] dek = new byte[48];
        Arrays.fill(dek, (byte) 2);
        byte[] iv = new byte[12];
        Arrays.fill(iv, (byte) 3);
        return new User(0, username, salt, "v=19,m=65536,t=3,p=1", dek, iv, now, now);
    }
}
