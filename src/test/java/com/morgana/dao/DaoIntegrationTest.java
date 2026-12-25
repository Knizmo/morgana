package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Cross-DAO behavior: foreign-key cascades and parameterized-SQL injection resistance. */
class DaoIntegrationTest {

    private static final String INJECTION = "admin'; DROP TABLE vault_entries; --";

    @TempDir
    Path tempDir;

    private TestDatabase database;
    private UserDao userDao;
    private VaultEntryDao entryDao;
    private AuditLogDao auditLogDao;

    @BeforeEach
    void setUp() throws SQLException {
        database = TestDatabase.create(tempDir);
        userDao = new UserDao(database.dataSource());
        entryDao = new VaultEntryDao(database.dataSource());
        auditLogDao = new AuditLogDao(database.dataSource());
    }

    @AfterEach
    void tearDown() {
        database.close();
    }

    @Test
    void deletingUserCascadesToEntriesAndAuditLogs() throws SQLException {
        User user = userDao.insert(newUser("alice"));
        EncryptedEntry entry = insertEntry(newEntry(user.userId()));
        auditLogDao.insert(
                newEvent(user.userId(), AuditEventType.CREATE_ENTRY, entry.entryId()));

        assertEquals(1, entryDao.findByUserId(user.userId()).size());
        assertEquals(1, auditLogDao.findByUserId(user.userId()).size());

        assertTrue(userDao.deleteById(user.userId()));

        assertTrue(entryDao.findByUserId(user.userId()).isEmpty(),
                "ON DELETE CASCADE must remove vault entries");
        assertTrue(auditLogDao.findByUserId(user.userId()).isEmpty(),
                "ON DELETE CASCADE must remove audit logs");
    }

    @Test
    void deletingEntryKeepsAuditLogAndNullsEntryId() throws SQLException {
        User user = userDao.insert(newUser("bob"));
        EncryptedEntry entry = insertEntry(newEntry(user.userId()));
        AuditEvent logged = auditLogDao.insert(
                newEvent(user.userId(), AuditEventType.CREATE_ENTRY, entry.entryId()));

        assertTrue(entryDao.deleteById(entry.userId(), entry.entryId()));

        AuditEvent remaining = auditLogDao.findById(logged.logId()).orElseThrow();
        assertNull(remaining.entryId(), "ON DELETE SET NULL must clear the entry reference");
        assertEquals(AuditEventType.CREATE_ENTRY, remaining.eventType());
    }

    @Test
    void sqlInjectionStyleUsernameIsStoredVerbatimAndTablesStayIntact() throws SQLException {
        User stored = userDao.insert(newUser(INJECTION));

        User loaded = userDao.findByUsername(INJECTION).orElseThrow();
        assertEquals(INJECTION, loaded.username());

        // The payload must not have executed: every v1 table still exists and is queryable.
        assertTrue(tableExists("users"));
        assertTrue(tableExists("vault_entries"));
        assertTrue(tableExists("audit_logs"));
        assertTrue(tableExists("schema_version"));

        EncryptedEntry entry = insertEntry(newEntry(stored.userId()));
        assertEquals(1, entryDao.findByUserId(stored.userId()).size());
        assertEquals(entry.entryId(), entryDao.findById(entry.entryId()).orElseThrow().entryId());
    }

    @Test
    void injectionStyleEventTypeOnDiskIsRejectedAsDataIntegrityError() throws SQLException {
        User user = userDao.insert(newUser("carol"));
        String payload = "x'; DELETE FROM audit_logs; --";
        // Written as a bound value directly, simulating a tampered row (the API only accepts
        // AuditEventType). The payload must be stored as data, not executed.
        try (Connection connection = database.dataSource().getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        "INSERT INTO audit_logs (user_id, event_type) VALUES (?, ?)")) {
            statement.setLong(1, user.userId());
            statement.setString(2, payload);
            statement.executeUpdate();
        }

        assertThrows(SQLException.class, () -> auditLogDao.findByUserId(user.userId()));
        assertTrue(tableExists("audit_logs"));
    }

    @Test
    void ciphertextBytesSurviveFullInsertReadCycle() throws SQLException {
        User user = userDao.insert(newUser("dave"));
        EncryptedEntry pending = newEntry(user.userId());

        EncryptedEntry stored = insertEntry(pending);
        EncryptedEntry reread = entryDao.findById(stored.entryId()).orElseThrow();

        assertArrayEquals(pending.serviceNameEnc(), reread.serviceNameEnc());
        assertArrayEquals(pending.serviceNameIv(), reread.serviceNameIv());
        assertArrayEquals(pending.usernameEnc(), reread.usernameEnc());
        assertArrayEquals(pending.usernameIv(), reread.usernameIv());
        assertArrayEquals(pending.passwordEnc(), reread.passwordEnc());
        assertArrayEquals(pending.passwordIv(), reread.passwordIv());
    }


    /** Inserts through the real transactional path, stamping the reserved id. */
    private EncryptedEntry insertEntry(EncryptedEntry template) throws SQLException {
        return entryDao.insert(template.userId(), id -> new EncryptedEntry(id, template.userId(),
                template.serviceNameEnc(), template.serviceNameIv(),
                template.usernameEnc(), template.usernameIv(),
                template.passwordEnc(), template.passwordIv(),
                template.notesEnc(), template.notesIv(),
                template.category(), template.createdAt(), template.updatedAt(),
                template.passwordChangedAt()));
    }

    private boolean tableExists(String table) throws SQLException {
        try (Connection connection = database.dataSource().getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")) {
            statement.setString(1, table);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() && resultSet.getInt(1) == 1;
            }
        }
    }

    private static User newUser(String username) {
        Instant now = Instant.now();
        return new User(0, username, bytes(16, (byte) 1), "v=19,m=65536,t=3,p=1",
                bytes(48, (byte) 2), bytes(12, (byte) 3), now, now);
    }

    private static EncryptedEntry newEntry(long userId) {
        Instant now = Instant.now();
        return new EncryptedEntry(0, userId,
                bytes(24, (byte) 4), bytes(12, (byte) 5),
                bytes(25, (byte) 6), bytes(12, (byte) 7),
                bytes(26, (byte) 8), bytes(12, (byte) 9),
                bytes(27, (byte) 10), bytes(12, (byte) 11),
                Category.LOGIN, now, now, now);
    }

    private static AuditEvent newEvent(long userId, AuditEventType eventType, Long entryId) {
        return new AuditEvent(0, userId, eventType, 12, entryId, Instant.now());
    }

    private static byte[] bytes(int length, byte value) {
        byte[] buffer = new byte[length];
        Arrays.fill(buffer, value);
        return buffer;
    }
}
