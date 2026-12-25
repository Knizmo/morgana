package com.morgana.dao;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.User;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.TimeZone;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Timestamp handling: SQLite stores UTC; the JVM zone must not shift it (#33). */
class JdbcSupportTest {

    private static final TimeZone TOKYO = TimeZone.getTimeZone("Asia/Tokyo");

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private UserDao userDao;
    private TimeZone originalZone;

    @BeforeEach
    void setUp() throws SQLException {
        originalZone = TimeZone.getDefault();
        database = DatabaseConfig.forFile(tempDir.resolve("timestamps.db"));
        new MigrationRunner(database.dataSource()).migrate();
        userDao = new UserDao(database.dataSource());
    }

    @AfterEach
    void tearDown() {
        TimeZone.setDefault(originalZone);
        database.close();
    }

    @Test
    void createdTimestampIsWithinAMinuteOfNowUnderTokyoZone() throws SQLException {
        TimeZone.setDefault(TOKYO);

        User stored = userDao.insert(newUser("tokyo-user"));

        Duration drift = Duration.between(stored.createdAt(), Instant.now()).abs();
        assertTrue(drift.toMinutes() < 1,
                "created_at drifted by " + drift + " — timestamps are being read in the JVM zone");
    }

    @Test
    void knownUtcTimestampIsReadAsTheSameInstantUnderTokyoZone() throws SQLException {
        TimeZone.setDefault(TOKYO);
        insertRawTimestamp("fixed-user", "2026-01-02 03:04:05");

        User stored = userDao.findByUsername("fixed-user").orElseThrow();

        assertEquals(Instant.parse("2026-01-02T03:04:05Z"), stored.createdAt());
        assertEquals(Instant.parse("2026-01-02T03:04:05Z"), stored.updatedAt());
    }

    @Test
    void nullTimestampFailsWithADataIntegrityError() throws SQLException {
        try (Connection connection = database.getConnection();
                Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery("SELECT NULL AS created_at")) {
            assertTrue(resultSet.next());
            SQLException failure = assertThrows(SQLException.class,
                    () -> JdbcSupport.getInstant(resultSet, "created_at"));
            assertTrue(failure.getMessage().contains("created_at"),
                    "error should name the offending column: " + failure.getMessage());
        }
    }

    @Test
    void everyDaoReadsTimestampsInUtc() throws SQLException {
        TimeZone.setDefault(TOKYO);
        User user = userDao.insert(newUser("dao-times"));
        VaultEntryDao entryDao = new VaultEntryDao(database.dataSource());
        AuditLogDao auditDao = new AuditLogDao(database.dataSource());
        long entryId = insertRawEntry(user.userId());
        com.morgana.model.AuditEvent event = auditDao.insert(new com.morgana.model.AuditEvent(0,
                user.userId(), com.morgana.model.AuditEventType.UNLOCK, null, entryId,
                Instant.now()));

        for (Instant timestamp : new Instant[] {user.createdAt(),
                entryDao.findById(entryId).orElseThrow().createdAt(),
                auditDao.findById(event.logId()).orElseThrow().createdAt()}) {
            assertTrue(Duration.between(timestamp, Instant.now()).abs().toMinutes() < 1,
                    "timestamp " + timestamp + " was read in the wrong zone");
        }
    }

    private long insertRawEntry(long userId) throws SQLException {
        try (Connection connection = database.getConnection();
                Statement statement = connection.createStatement()) {
            statement.execute("""
                    INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                        username_enc, username_iv, password_enc, password_iv, category)
                    VALUES (%d, randomblob(24), randomblob(12), randomblob(24), randomblob(12),
                        randomblob(24), randomblob(12), 'LOGIN')
                    """.formatted(userId));
            try (ResultSet keys = statement.executeQuery("SELECT last_insert_rowid()")) {
                return keys.next() ? keys.getLong(1) : -1;
            }
        }
    }

    private void insertRawTimestamp(String username, String utcText) throws SQLException {
        try (Connection connection = database.getConnection();
                PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO users (username, kdf_salt, argon2_params, encrypted_dek,
                            wrapped_dek_iv, created_at, updated_at)
                        VALUES (?, randomblob(16), 'v=19,m=65536,t=3,p=1', randomblob(48),
                            randomblob(12), ?, ?)
                        """)) {
            statement.setString(1, username);
            statement.setString(2, utcText);
            statement.setString(3, utcText);
            statement.executeUpdate();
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
