package com.morgana.dao;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;

/**
 * Small JDBC binding helpers shared by the DAOs — type mapping only, never SQL assembly.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
final class JdbcSupport {

    private JdbcSupport() {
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

    /** Reads a {@code TIMESTAMP} column as an {@link Instant}, preserving SQL {@code NULL}. */
    static Instant getInstant(ResultSet resultSet, String column) throws SQLException {
        Timestamp timestamp = resultSet.getTimestamp(column);
        return timestamp == null ? null : timestamp.toInstant();
    }
}
