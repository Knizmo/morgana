package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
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

class AuditLogDaoTest {

    @TempDir
    Path tempDir;

    private TestDatabase database;
    private UserDao userDao;
    private AuditLogDao auditLogDao;
    private long userId;

    @BeforeEach
    void setUp() throws SQLException {
        database = TestDatabase.create(tempDir);
        userDao = new UserDao(database.dataSource());
        auditLogDao = new AuditLogDao(database.dataSource());
        userId = userDao.insert(newUser("alice")).userId();
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void insertWithNullableFieldsRoundTrips() throws SQLException {
        AuditEvent stored = auditLogDao.insert(newEvent(userId, AuditEventType.UNLOCK, null, null));

        assertTrue(stored.logId() > 0);
        AuditEvent found = auditLogDao.findById(stored.logId()).orElseThrow();
        assertEquals(userId, found.userId());
        assertEquals(AuditEventType.UNLOCK, found.eventType());
        assertNull(found.riskScore());
        assertNull(found.entryId());
    }

    @Test
    void insertWithRiskScoreAndEntryReferenceRoundTrips() throws SQLException {
        VaultEntryDao entryDao = new VaultEntryDao(database.dataSource());
        EncryptedEntry template = TestEntries.newEntry(userId);
        long entryId = entryDao.insert(userId, TestEntries.withId(template)).entryId();

        AuditEvent stored = auditLogDao.insert(
                newEvent(userId, AuditEventType.CREATE_ENTRY, 87, entryId));

        AuditEvent found = auditLogDao.findById(stored.logId()).orElseThrow();
        assertEquals(AuditEventType.CREATE_ENTRY, found.eventType());
        assertEquals(87, found.riskScore());
        assertEquals(entryId, found.entryId());
    }

    @Test
    void findByUserIdReturnsNewestFirst() throws SQLException {
        long first = auditLogDao.insert(
                newEvent(userId, AuditEventType.UNLOCK, null, null)).logId();
        long second = auditLogDao.insert(
                newEvent(userId, AuditEventType.LOCK, null, null)).logId();

        List<AuditEvent> events = auditLogDao.findByUserId(userId);

        assertEquals(2, events.size());
        assertEquals(second, events.get(0).logId());
        assertEquals(first, events.get(1).logId());
        assertTrue(auditLogDao.findByUserId(userId + 1000).isEmpty());
    }

    @Test
    void findRecentRespectsLimit() throws SQLException {
        auditLogDao.insert(newEvent(userId, AuditEventType.UNLOCK, null, null));
        auditLogDao.insert(newEvent(userId, AuditEventType.CREATE_ENTRY, null, null));
        auditLogDao.insert(newEvent(userId, AuditEventType.LOCK, null, null));

        List<AuditEvent> recent = auditLogDao.findRecentByUserId(userId, 2);

        assertEquals(2, recent.size());
        assertEquals(AuditEventType.LOCK, recent.get(0).eventType());
        assertEquals(AuditEventType.CREATE_ENTRY, recent.get(1).eventType());
        assertTrue(auditLogDao.findRecentByUserId(userId, 0).isEmpty());
    }

    @Test
    void unknownEventTypeOnDiskRaisesCheckedSqlException() throws SQLException {
        // Bypass the API and write free text directly, simulating a tampered database file.
        try (java.sql.Connection connection = database.dataSource().getConnection();
                java.sql.Statement statement = connection.createStatement()) {
            statement.executeUpdate("INSERT INTO audit_logs (user_id, event_type) VALUES ("
                    + userId + ", 'NOT_AN_EVENT')");
        }

        SQLException failure = assertThrows(SQLException.class,
                () -> auditLogDao.findByUserId(userId));
        assertTrue(failure.getMessage().contains("event_type"),
                "data-integrity error should name the column: " + failure.getMessage());
    }

    @Test
    void deleteByUserIdRemovesAllEventsOfUser() throws SQLException {
        auditLogDao.insert(newEvent(userId, AuditEventType.UNLOCK, null, null));
        auditLogDao.insert(newEvent(userId, AuditEventType.LOCK, null, null));

        assertEquals(2, auditLogDao.deleteByUserId(userId));

        assertTrue(auditLogDao.findByUserId(userId).isEmpty());
        assertEquals(0, auditLogDao.deleteByUserId(userId));
    }

    private static AuditEvent newEvent(long userId, AuditEventType eventType, Integer riskScore,
            Long entryId) {
        return new AuditEvent(0, userId, eventType, riskScore, entryId, Instant.now());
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

    /** Minimal valid entry used only when an audit row needs an entry reference. */
    private static final class TestEntries {
        private static com.morgana.model.EncryptedEntry newEntry(long userId) {
            Instant now = Instant.now();
            byte[] iv = new byte[12];
            Arrays.fill(iv, (byte) 4);
            return new com.morgana.model.EncryptedEntry(0, userId,
                    new byte[20], iv, new byte[20], iv, new byte[20], iv, null, null,
                    com.morgana.model.Category.LOGIN, now, now, now);
        }

        private static java.util.function.LongFunction<com.morgana.model.EncryptedEntry> withId(
                com.morgana.model.EncryptedEntry template) {
            return id -> new com.morgana.model.EncryptedEntry(id, template.userId(),
                    template.serviceNameEnc(), template.serviceNameIv(),
                    template.usernameEnc(), template.usernameIv(),
                    template.passwordEnc(), template.passwordIv(),
                    template.notesEnc(), template.notesIv(),
                    template.category(), template.createdAt(), template.updatedAt(),
                    template.passwordChangedAt());
        }
    }
}
