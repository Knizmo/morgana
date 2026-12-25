package com.morgana.dao;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * JDBC access to the {@code audit_logs} table: append events and read them back.
 *
 * <p>Audit rows carry no secret material (event type, optional risk score, optional entry
 * reference, timestamp) and are not integrity-protected on disk — see docs/THREAT_MODEL.md §4.
 * Parameterized SQL only.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class AuditLogDao {

    private static final String INSERT = """
            INSERT INTO audit_logs (user_id, event_type, risk_score, entry_id)
            VALUES (?, ?, ?, ?)
            """;
    private static final String SELECT_COLUMNS = """
            SELECT log_id, user_id, event_type, risk_score, entry_id, created_at
            FROM audit_logs
            """;
    private static final String SELECT_BY_ID = SELECT_COLUMNS + " WHERE log_id = ?";
    private static final String SELECT_BY_USER_ID =
            SELECT_COLUMNS + " WHERE user_id = ? ORDER BY created_at DESC, log_id DESC";
    /**
     * Insertion order, independent of the stored timestamps: {@code log_id} only grows, so moving
     * the system clock back cannot reorder events (used by failed-unlock counting).
     */
    private static final String SELECT_BY_USER_ID_BY_LOG_ID =
            SELECT_COLUMNS + " WHERE user_id = ? ORDER BY log_id DESC";
    private static final String SELECT_RECENT_BY_USER_ID =
            SELECT_COLUMNS + " WHERE user_id = ? ORDER BY created_at DESC, log_id DESC LIMIT ?";
    private static final String DELETE_BY_USER_ID = "DELETE FROM audit_logs WHERE user_id = ?";

    private final DataSource dataSource;

    public AuditLogDao(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    /**
     * Appends an event, ignoring {@link AuditEvent#logId()} and the timestamp (the database assigns
     * it).
     *
     * @return the stored row, with generated id and timestamp
     */
    public AuditEvent insert(AuditEvent event) throws SQLException {
        Objects.requireNonNull(event, "event");
        long logId;
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        INSERT, Statement.RETURN_GENERATED_KEYS)) {
            statement.setLong(1, event.userId());
            statement.setString(2, event.eventType().name());
            if (event.riskScore() == null) {
                statement.setNull(3, Types.INTEGER);
            } else {
                statement.setInt(3, event.riskScore());
            }
            if (event.entryId() == null) {
                statement.setNull(4, Types.BIGINT);
            } else {
                statement.setLong(4, event.entryId());
            }
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("INSERT INTO audit_logs returned no generated key");
                }
                logId = keys.getLong(1);
            }
        }
        return findById(logId).orElseThrow(
                () -> new SQLException("Audit event " + logId + " disappeared after insert"));
    }

    /** Finds an event by primary key. */
    public Optional<AuditEvent> findById(long logId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, logId);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? Optional.of(map(resultSet)) : Optional.empty();
            }
        }
    }

    /** Lists a user's events, newest first. */
    public List<AuditEvent> findByUserId(long userId) throws SQLException {
        List<AuditEvent> events = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_USER_ID)) {
            statement.setLong(1, userId);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    events.add(map(resultSet));
                }
            }
        }
        return events;
    }

    /**
     * Lists a user's events newest-first by insertion order ({@code log_id DESC}), regardless of
     * the {@code created_at} timestamps.
     */
    public List<AuditEvent> findByUserIdOrderedByLogId(long userId) throws SQLException {
        List<AuditEvent> events = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement =
                        connection.prepareStatement(SELECT_BY_USER_ID_BY_LOG_ID)) {
            statement.setLong(1, userId);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    events.add(map(resultSet));
                }
            }
        }
        return events;
    }

    /** Lists the newest {@code limit} events of a user. */
    public List<AuditEvent> findRecentByUserId(long userId, int limit) throws SQLException {
        if (limit < 0) {
            throw new IllegalArgumentException("limit must not be negative");
        }
        List<AuditEvent> events = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement =
                        connection.prepareStatement(SELECT_RECENT_BY_USER_ID)) {
            statement.setLong(1, userId);
            statement.setInt(2, limit);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    events.add(map(resultSet));
                }
            }
        }
        return events;
    }

    /**
     * Deletes every event of a user (e.g. when purging audit history; deleting the user cascades
     * anyway).
     *
     * @return number of deleted rows
     */
    public int deleteByUserId(long userId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(DELETE_BY_USER_ID)) {
            statement.setLong(1, userId);
            return statement.executeUpdate();
        }
    }

    private static AuditEvent map(ResultSet resultSet) throws SQLException {
        int riskScore = resultSet.getInt("risk_score");
        Integer nullableRiskScore = resultSet.wasNull() ? null : riskScore;
        long entryId = resultSet.getLong("entry_id");
        Long nullableEntryId = resultSet.wasNull() ? null : entryId;
        return new AuditEvent(
                resultSet.getLong("log_id"),
                resultSet.getLong("user_id"),
                parseEventType(resultSet.getString("event_type")),
                nullableRiskScore,
                nullableEntryId,
                JdbcSupport.getInstant(resultSet, "created_at"));
    }

    /**
     * Parses {@code audit_logs.event_type} strictly against the fixed enum: an unknown value is a
     * data-integrity error (checked {@code SQLException}), never free text (OWASP A09, #18).
     */
    private static AuditEventType parseEventType(String value) throws SQLException {
        if (value == null) {
            throw new SQLException("Missing event_type in audit_logs (data integrity error)");
        }
        try {
            return AuditEventType.valueOf(value);
        } catch (IllegalArgumentException e) {
            throw new SQLException(
                    "Unknown event_type in audit_logs (data integrity error)", e);
        }
    }
}
