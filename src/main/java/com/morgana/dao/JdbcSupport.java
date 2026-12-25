package com.morgana.dao;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Calendar;
import java.util.Objects;
import java.util.TimeZone;

/**
 * Small JDBC binding helpers shared by the DAOs — type mapping only, never SQL assembly.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
final class JdbcSupport {

    private JdbcSupport() {
    }

    /** Matches SQLite's {@code CURRENT_TIMESTAMP} text format, in UTC. */
    private static final DateTimeFormatter SQLITE_UTC =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneOffset.UTC);

    /**
     * Binds an {@link Instant} as SQLite UTC timestamp text, exactly like {@code CURRENT_TIMESTAMP}.
     * Writing a pre-formatted UTC string avoids JDBC timestamp timezone conversion on the way in.
     */
    static void setInstant(PreparedStatement statement, int index, Instant value)
            throws SQLException {
        Objects.requireNonNull(value, "value");
        statement.setString(index, SQLITE_UTC.format(value));
    }

    /** Binds a nullable BLOB; {@code null} becomes SQL {@code NULL} instead of a bad empty array. */
    static void setBytesOrNull(PreparedStatement statement, int index, byte[] value)
            throws SQLException {
        if (value == null) {
            statement.setNull(index, Types.BLOB);
        } else {
            statement.setBytes(index, value);
        }
    }

    /**
     * Reads a {@code TIMESTAMP} column as an {@link Instant}.
     *
     * <p>SQLite's {@code CURRENT_TIMESTAMP} stores UTC text ({@code YYYY-MM-DD HH:MM:SS}). The
     * timestamp is therefore read with an explicit UTC calendar: the default
     * {@code getTimestamp(String)} interprets that text in the JVM's default zone, which shifts
     * every value by the UTC offset (9 hours on a Tokyo machine).
     *
     * <p>A SQL {@code NULL} is a data-integrity error, not a normal state: the v1 schema declares
     * every timestamp {@code NOT NULL}, so returning {@code null} would only defer the failure to a
     * record constructor as an opaque {@link NullPointerException}.
     *
     * @throws SQLException if the column is {@code NULL} or cannot be parsed
     */
    static Instant getInstant(ResultSet resultSet, String column) throws SQLException {
        Timestamp timestamp = resultSet.getTimestamp(column,
                Calendar.getInstance(TimeZone.getTimeZone("UTC")));
        if (timestamp == null) {
            throw new SQLException("Missing timestamp in column '" + column
                    + "' (data integrity error)");
        }
        return timestamp.toInstant();
    }
}
