package com.morgana.dao;

import com.morgana.model.Category;
import com.morgana.model.EncryptedEntry;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * JDBC access to the {@code vault_entries} table.
 *
 * <p>Moves ciphertext bytes and IVs only — no cryptography, no key material, no plaintext. Every
 * encrypted field carries its own dedicated IV column (docs/CRYPTO_DESIGN.md Decision 1).
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class VaultEntryDao {

    private static final String INSERT = """
            INSERT INTO vault_entries (user_id, service_name_enc, service_name_iv,
                username_enc, username_iv, password_enc, password_iv,
                notes_enc, notes_iv, category)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;
    private static final String SELECT_COLUMNS = """
            SELECT entry_id, user_id, service_name_enc, service_name_iv,
                   username_enc, username_iv, password_enc, password_iv,
                   notes_enc, notes_iv, category, created_at, updated_at
            FROM vault_entries
            """;
    private static final String SELECT_BY_ID = SELECT_COLUMNS + " WHERE entry_id = ?";
    private static final String SELECT_BY_USER_ID =
            SELECT_COLUMNS + " WHERE user_id = ? ORDER BY entry_id";
    private static final String UPDATE = """
            UPDATE vault_entries
            SET service_name_enc = ?, service_name_iv = ?,
                username_enc = ?, username_iv = ?,
                password_enc = ?, password_iv = ?,
                notes_enc = ?, notes_iv = ?, category = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE entry_id = ?
            """;
    private static final String DELETE_BY_ID = "DELETE FROM vault_entries WHERE entry_id = ?";

    private final DataSource dataSource;

    public VaultEntryDao(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    /**
     * Inserts an entry, ignoring {@link EncryptedEntry#entryId()} and the timestamps (the database
     * assigns them).
     *
     * @return the stored row, with generated id and timestamps
     */
    public EncryptedEntry insert(EncryptedEntry entry) throws SQLException {
        Objects.requireNonNull(entry, "entry");
        long entryId;
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        INSERT, Statement.RETURN_GENERATED_KEYS)) {
            statement.setLong(1, entry.userId());
            statement.setBytes(2, entry.serviceNameEnc());
            statement.setBytes(3, entry.serviceNameIv());
            statement.setBytes(4, entry.usernameEnc());
            statement.setBytes(5, entry.usernameIv());
            statement.setBytes(6, entry.passwordEnc());
            statement.setBytes(7, entry.passwordIv());
            JdbcSupport.setBytesOrNull(statement, 8, entry.notesEnc());
            JdbcSupport.setBytesOrNull(statement, 9, entry.notesIv());
            statement.setString(10, entry.category().name());
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("INSERT INTO vault_entries returned no generated key");
                }
                entryId = keys.getLong(1);
            }
        }
        return findById(entryId).orElseThrow(
                () -> new SQLException("Entry " + entryId + " disappeared after insert"));
    }

    /** Finds an entry by primary key. */
    public Optional<EncryptedEntry> findById(long entryId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, entryId);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? Optional.of(map(resultSet)) : Optional.empty();
            }
        }
    }

    /** Lists all of a user's entries, ordered by id. */
    public List<EncryptedEntry> findByUserId(long userId) throws SQLException {
        List<EncryptedEntry> entries = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_USER_ID)) {
            statement.setLong(1, userId);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    entries.add(map(resultSet));
                }
            }
        }
        return entries;
    }

    /**
     * Updates every ciphertext/IV/category field of an existing entry and refreshes
     * {@code updated_at}. Ownership ({@code user_id}) and the row id are immutable.
     *
     * @return {@code true} if the entry existed and was updated
     */
    public boolean update(EncryptedEntry entry) throws SQLException {
        Objects.requireNonNull(entry, "entry");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(UPDATE)) {
            statement.setBytes(1, entry.serviceNameEnc());
            statement.setBytes(2, entry.serviceNameIv());
            statement.setBytes(3, entry.usernameEnc());
            statement.setBytes(4, entry.usernameIv());
            statement.setBytes(5, entry.passwordEnc());
            statement.setBytes(6, entry.passwordIv());
            JdbcSupport.setBytesOrNull(statement, 7, entry.notesEnc());
            JdbcSupport.setBytesOrNull(statement, 8, entry.notesIv());
            statement.setString(9, entry.category().name());
            statement.setLong(10, entry.entryId());
            return statement.executeUpdate() > 0;
        }
    }

    /** Deletes an entry; related audit rows keep their history via {@code ON DELETE SET NULL}. */
    public boolean deleteById(long entryId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(DELETE_BY_ID)) {
            statement.setLong(1, entryId);
            return statement.executeUpdate() > 0;
        }
    }

    private static EncryptedEntry map(ResultSet resultSet) throws SQLException {
        return new EncryptedEntry(
                resultSet.getLong("entry_id"),
                resultSet.getLong("user_id"),
                resultSet.getBytes("service_name_enc"),
                resultSet.getBytes("service_name_iv"),
                resultSet.getBytes("username_enc"),
                resultSet.getBytes("username_iv"),
                resultSet.getBytes("password_enc"),
                resultSet.getBytes("password_iv"),
                resultSet.getBytes("notes_enc"),
                resultSet.getBytes("notes_iv"),
                Category.valueOf(resultSet.getString("category")),
                JdbcSupport.getInstant(resultSet, "created_at"),
                JdbcSupport.getInstant(resultSet, "updated_at"));
    }
}
