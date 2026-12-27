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
import java.util.function.BiFunction;
import java.util.function.LongFunction;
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
            INSERT INTO vault_entries (entry_id, user_id, service_name_enc, service_name_iv,
                username_enc, username_iv, password_enc, password_iv,
                notes_enc, notes_iv, category, password_changed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;
    private static final String SELECT_COLUMNS = """
            SELECT entry_id, user_id, service_name_enc, service_name_iv,
                   username_enc, username_iv, password_enc, password_iv,
                   notes_enc, notes_iv, category, created_at, updated_at,
                   password_changed_at
            FROM vault_entries
            """;
    private static final String SELECT_BY_ID = SELECT_COLUMNS + " WHERE entry_id = ?";
    private static final String SELECT_BY_USER_ID =
            SELECT_COLUMNS + " WHERE user_id = ? ORDER BY entry_id";
    private static final String SELECT_BY_USER_ID_AND_CATEGORY =
            SELECT_COLUMNS + " WHERE user_id = ? AND category = ? ORDER BY entry_id";
    private static final String COUNT_BY_USER_ID_AND_CATEGORY =
            "SELECT COUNT(*) FROM vault_entries WHERE user_id = ? AND category = ?";
    private static final String UPDATE = """
            UPDATE vault_entries
            SET service_name_enc = ?, service_name_iv = ?,
                username_enc = ?, username_iv = ?,
                password_enc = ?, password_iv = ?,
                notes_enc = ?, notes_iv = ?, category = ?,
                updated_at = CURRENT_TIMESTAMP,
                password_changed_at = CASE WHEN ? THEN CURRENT_TIMESTAMP
                                           ELSE password_changed_at END
            WHERE entry_id = ? AND user_id = ?
            """;
    private static final String DELETE_BY_ID =
            "DELETE FROM vault_entries WHERE entry_id = ? AND user_id = ?";
    /**
     * Next id for an explicit insert. {@code sqlite_sequence} for an AUTOINCREMENT table only ever
     * grows, so a deleted id is never handed out again; the {@code MAX(entry_id)} term guards
     * against a database whose sequence row is missing.
     */
    private static final String NEXT_ENTRY_ID = """
            SELECT MAX(
                       COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'vault_entries'), 0),
                       COALESCE((SELECT MAX(entry_id) FROM vault_entries), 0)
                   ) + 1
            """;

    private final DataSource dataSource;

    public VaultEntryDao(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    /**
     * Inserts a new entry inside one transaction, with the {@code entry_id} known <em>before</em>
     * the ciphertext is built.
     *
     * <p>The {@code entry_id} is bound as GCM additional data (docs/CRYPTO_DESIGN.md Decision 1),
     * so it must exist before encryption. This method reserves the next id inside
     * {@code BEGIN IMMEDIATE}, hands it to {@code builder}, and inserts the returned row with that
     * explicit id. The builder is where the session layer encrypts — this DAO never touches keys.
     *
     * <p>Any failure (builder exception, constraint violation, bad id) rolls the transaction back,
     * so a half-built entry is never written.
     *
     * @param userId owner; the built entry must have the same {@code user_id}
     * @param builder receives the reserved id and returns the fully encrypted entry
     * @return the stored row, with database timestamps
     */
    public EncryptedEntry insert(long userId, LongFunction<EncryptedEntry> builder)
            throws SQLException {
        Objects.requireNonNull(builder, "builder");
        long entryId;
        try (Connection connection = dataSource.getConnection()) {
            try {
                execute(connection, "BEGIN IMMEDIATE");
                entryId = nextEntryId(connection);
                EncryptedEntry entry;
                try {
                    entry = Objects.requireNonNull(builder.apply(entryId),
                            "entry builder returned null");
                } catch (RuntimeException e) {
                    throw new SQLException("Entry builder failed; nothing was written", e);
                }
                if (entry.entryId() != entryId) {
                    throw new IllegalArgumentException("Builder must use the reserved id "
                            + entryId + ", got " + entry.entryId());
                }
                if (entry.userId() != userId) {
                    throw new IllegalArgumentException("Builder returned user_id "
                            + entry.userId() + ", expected " + userId);
                }
                insertRow(connection, entry);
                execute(connection, "COMMIT");
            } catch (SQLException | RuntimeException e) {
                rollbackQuietly(connection);
                throw e;
            }
        }
        return findById(entryId).orElseThrow(
                () -> new SQLException("Entry " + entryId + " disappeared after insert"));
    }

    /**
     * Inserts several entries in <b>one transaction</b>, with every {@code entry_id} known before
     * its ciphertext is built.
     *
     * <p>Used by backup import: either every row is written or none is. The transaction runs on a
     * single connection with {@code BEGIN IMMEDIATE}, reserves sequential ids, calls the builder
     * once per source item, inserts all rows with those explicit ids, and commits. Any builder
     * failure, constraint violation or bad id rolls the whole batch back, leaving no partial
     * import.
     *
     * @param userId owner of every inserted row
     * @param sources items handed to the builder in order
     * @param builder receives a source item and its reserved id, returns the encrypted entry
     * @return the stored rows in input order, read back after commit
     */
    public <T> List<EncryptedEntry> insertAll(long userId, List<T> sources,
            BiFunction<? super T, Long, EncryptedEntry> builder) throws SQLException {
        Objects.requireNonNull(sources, "sources");
        Objects.requireNonNull(builder, "builder");
        if (sources.isEmpty()) {
            return List.of();
        }
        List<Long> ids = new ArrayList<>(sources.size());
        try (Connection connection = dataSource.getConnection()) {
            try {
                execute(connection, "BEGIN IMMEDIATE");
                long nextId = nextEntryId(connection);
                for (T source : sources) {
                    long entryId = nextId++;
                    EncryptedEntry entry;
                    try {
                        entry = Objects.requireNonNull(builder.apply(source, entryId),
                                "entry builder returned null");
                    } catch (RuntimeException e) {
                        throw new SQLException("Entry builder failed; nothing was written", e);
                    }
                    if (entry.entryId() != entryId) {
                        throw new IllegalArgumentException("Builder must use the reserved id "
                                + entryId + ", got " + entry.entryId());
                    }
                    if (entry.userId() != userId) {
                        throw new IllegalArgumentException("Builder returned user_id "
                                + entry.userId() + ", expected " + userId);
                    }
                    insertRow(connection, entry);
                    ids.add(entryId);
                }
                execute(connection, "COMMIT");
            } catch (SQLException | RuntimeException e) {
                rollbackQuietly(connection);
                throw e;
            }
        }
        List<EncryptedEntry> stored = new ArrayList<>(ids.size());
        for (long entryId : ids) {
            stored.add(findById(entryId).orElseThrow(
                    () -> new SQLException("Entry " + entryId + " disappeared after insert")));
        }
        return stored;
    }

    private static void insertRow(Connection connection, EncryptedEntry entry) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT)) {
            // The reserved id is written explicitly: the ciphertext AAD was built with it, so the
            // row must carry exactly that id, not one SQLite picks again via AUTOINCREMENT.
            statement.setLong(1, entry.entryId());
            statement.setLong(2, entry.userId());
            statement.setBytes(3, entry.serviceNameEnc());
            statement.setBytes(4, entry.serviceNameIv());
            statement.setBytes(5, entry.usernameEnc());
            statement.setBytes(6, entry.usernameIv());
            statement.setBytes(7, entry.passwordEnc());
            statement.setBytes(8, entry.passwordIv());
            JdbcSupport.setBytesOrNull(statement, 9, entry.notesEnc());
            JdbcSupport.setBytesOrNull(statement, 10, entry.notesIv());
            statement.setString(11, entry.category().name());
            JdbcSupport.setInstant(statement, 12, entry.passwordChangedAt());
            statement.executeUpdate();
        }
    }

    private static long nextEntryId(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(NEXT_ENTRY_ID)) {
            if (!resultSet.next()) {
                throw new SQLException("Could not determine the next entry_id");
            }
            return resultSet.getLong(1);
        }
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    private static void rollbackQuietly(Connection connection) {
        try (Statement statement = connection.createStatement()) {
            statement.execute("ROLLBACK");
        } catch (SQLException ignored) {
            // No transaction was active; the original failure is what matters.
        }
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
     * <p>{@code passwordChangedAt} moves only when the caller says the password itself changed:
     * ciphertexts are re-encrypted with a fresh IV on every update, so the DAO cannot tell by
     * comparing bytes. Editing notes or the category must not reset the password's age.
     *
     * <p>The write is owner-scoped ({@code WHERE entry_id = ? AND user_id = ?}): a caller that
     * passes the wrong owner id changes nothing and gets {@code false} (OWASP A01, issue #36).
     *
     * @param userId owner that must match the stored row
     * @param passwordChanged {@code true} only when the plaintext password differs
     * @return {@code true} if the entry existed, belongs to {@code userId} and was updated
     */
    public boolean update(long userId, EncryptedEntry entry, boolean passwordChanged)
            throws SQLException {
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
            statement.setBoolean(10, passwordChanged);
            statement.setLong(11, entry.entryId());
            statement.setLong(12, userId);
            return statement.executeUpdate() > 0;
        }
    }

    /**
     * Lists a user's entries of one category, ordered by id.
     *
     * <p>Uses the plaintext {@code category} column so filtering happens in SQL without decrypting
     * the vault (docs/CRYPTO_DESIGN.md Decision 4).
     */
    public List<EncryptedEntry> findByUserIdAndCategory(long userId, Category category)
            throws SQLException {
        Objects.requireNonNull(category, "category");
        List<EncryptedEntry> entries = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement =
                        connection.prepareStatement(SELECT_BY_USER_ID_AND_CATEGORY)) {
            statement.setLong(1, userId);
            statement.setString(2, category.name());
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    entries.add(map(resultSet));
                }
            }
        }
        return entries;
    }

    /** Counts a user's entries of one category directly in SQL. */
    public long countByUserIdAndCategory(long userId, Category category) throws SQLException {
        Objects.requireNonNull(category, "category");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement =
                        connection.prepareStatement(COUNT_BY_USER_ID_AND_CATEGORY)) {
            statement.setLong(1, userId);
            statement.setString(2, category.name());
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? resultSet.getLong(1) : 0L;
            }
        }
    }

    /**
     * Deletes an owner-scoped entry; related audit rows keep their history via
     * {@code ON DELETE SET NULL}.
     *
     * @return {@code true} if the entry existed, belongs to {@code userId} and was deleted
     */
    public boolean deleteById(long userId, long entryId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(DELETE_BY_ID)) {
            statement.setLong(1, entryId);
            statement.setLong(2, userId);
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
                parseCategory(resultSet.getString("category")),
                JdbcSupport.getInstant(resultSet, "created_at"),
                JdbcSupport.getInstant(resultSet, "updated_at"),
                JdbcSupport.getInstant(resultSet, "password_changed_at"));
    }

    /**
     * Parses the plaintext {@code category} column, failing closed with a checked data-integrity
     * error instead of an unchecked {@code IllegalArgumentException} (OWASP A10, issue #36).
     */
    private static Category parseCategory(String value) throws SQLException {
        if (value == null) {
            throw new SQLException("Missing category in vault_entries (data integrity error)");
        }
        try {
            return Category.valueOf(value);
        } catch (IllegalArgumentException e) {
            throw new SQLException(
                    "Unknown category value in vault_entries (data integrity error)", e);
        }
    }
}
