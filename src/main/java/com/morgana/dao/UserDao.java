package com.morgana.dao;

import com.morgana.model.User;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongFunction;
import javax.sql.DataSource;

/**
 * JDBC access to the {@code users} table.
 *
 * <p>Parameterized SQL only; carries KDF metadata and wrapped ciphertext, never a password or key.
 * This class has no cryptography and never imports {@code service.crypto}.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class UserDao {

    private static final String INSERT = """
            INSERT INTO users (username, kdf_salt, argon2_params, encrypted_dek, wrapped_dek_iv)
            VALUES (?, ?, ?, ?, ?)
            """;
    private static final String INSERT_WITH_ID = """
            INSERT INTO users (user_id, username, kdf_salt, argon2_params, encrypted_dek,
                wrapped_dek_iv)
            VALUES (?, ?, ?, ?, ?, ?)
            """;
    private static final String NEXT_USER_ID =
            "SELECT COALESCE(MAX(user_id), 0) + 1 FROM users";
    private static final String SELECT_COLUMNS = """
            SELECT user_id, username, kdf_salt, argon2_params, encrypted_dek, wrapped_dek_iv,
                   created_at, updated_at
            FROM users
            """;
    private static final String SELECT_BY_ID = SELECT_COLUMNS + " WHERE user_id = ?";
    private static final String SELECT_FIRST = SELECT_COLUMNS + " ORDER BY user_id LIMIT 1";
    private static final String SELECT_BY_USERNAME = SELECT_COLUMNS + " WHERE username = ?";
    private static final String UPDATE_WRAPPED_DEK = """
            UPDATE users
            SET kdf_salt = ?, argon2_params = ?, encrypted_dek = ?, wrapped_dek_iv = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE user_id = ?
            """;
    private static final String DELETE_BY_ID = "DELETE FROM users WHERE user_id = ?";

    private final DataSource dataSource;

    public UserDao(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    /**
     * Inserts a user, ignoring {@link User#userId()} and the timestamps (the database assigns them).
     *
     * @return the stored row, with generated id and timestamps
     */
    public User insert(User user) throws SQLException {
        Objects.requireNonNull(user, "user");
        long userId;
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(
                        INSERT, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, user.username());
            statement.setBytes(2, user.kdfSalt());
            statement.setString(3, user.argon2Params());
            statement.setBytes(4, user.encryptedDek());
            statement.setBytes(5, user.wrappedDekIv());
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new SQLException("INSERT INTO users returned no generated key");
                }
                userId = keys.getLong(1);
            }
        }
        return findById(userId).orElseThrow(
                () -> new SQLException("User " + userId + " disappeared after insert"));
    }

    /**
     * Inserts the single local vault user inside one transaction, with {@code user_id} known
     * <em>before</em> the DEK is wrapped.
     *
     * <p>The DEK-wrapping AAD is {@code morgana:v1:dek:<user_id>} (docs/CRYPTO_DESIGN.md Decision 1),
     * so the id must exist before encryption — the same ordering problem entries have (see
     * {@link VaultEntryDao#insert(long, java.util.function.LongFunction)}). The builder receives the
     * reserved id, wraps the DEK with it, and returns the finished row; any failure rolls back.
     *
     * @param builder receives the reserved id and returns the row to insert
     * @return the stored row, with database timestamps
     */
    public User insert(LongFunction<User> builder) throws SQLException {
        Objects.requireNonNull(builder, "builder");
        long userId;
        try (Connection connection = dataSource.getConnection()) {
            try {
                execute(connection, "BEGIN IMMEDIATE");
                userId = nextUserId(connection);
                User user;
                try {
                    user = Objects.requireNonNull(builder.apply(userId),
                            "user builder returned null");
                } catch (RuntimeException e) {
                    throw new SQLException("User builder failed; nothing was written", e);
                }
                if (user.userId() != userId) {
                    throw new IllegalArgumentException("Builder must use the reserved id "
                            + userId + ", got " + user.userId());
                }
                try (PreparedStatement statement =
                        connection.prepareStatement(INSERT_WITH_ID)) {
                    statement.setLong(1, user.userId());
                    statement.setString(2, user.username());
                    statement.setBytes(3, user.kdfSalt());
                    statement.setString(4, user.argon2Params());
                    statement.setBytes(5, user.encryptedDek());
                    statement.setBytes(6, user.wrappedDekIv());
                    statement.executeUpdate();
                }
                execute(connection, "COMMIT");
            } catch (SQLException | RuntimeException e) {
                rollbackQuietly(connection);
                throw e;
            }
        }
        return findById(userId).orElseThrow(
                () -> new SQLException("User " + userId + " disappeared after insert"));
    }

    private static long nextUserId(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(NEXT_USER_ID)) {
            if (!resultSet.next()) {
                throw new SQLException("Could not determine the next user_id");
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

    /** Finds a user by primary key. */
    public Optional<User> findById(long userId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, userId);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? Optional.of(map(resultSet)) : Optional.empty();
            }
        }
    }

    /** Finds the single local vault user, if the vault has been created. */
    public Optional<User> findFirst() throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_FIRST);
                ResultSet resultSet = statement.executeQuery()) {
            return resultSet.next() ? Optional.of(map(resultSet)) : Optional.empty();
        }
    }

    /** Finds a user by the unique username. */
    public Optional<User> findByUsername(String username) throws SQLException {
        Objects.requireNonNull(username, "username");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(SELECT_BY_USERNAME)) {
            statement.setString(1, username);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? Optional.of(map(resultSet)) : Optional.empty();
            }
        }
    }

    /**
     * Stores a re-wrapped DEK (master-password change): new salt, params, wrapped DEK, and IV in one
     * row update. Vault entries are untouched, and {@code updated_at} is refreshed.
     *
     * @return {@code true} if the user existed and was updated
     */
    public boolean updateWrappedDek(long userId, byte[] kdfSalt, String argon2Params,
            byte[] encryptedDek, byte[] wrappedDekIv) throws SQLException {
        Objects.requireNonNull(kdfSalt, "kdfSalt");
        Objects.requireNonNull(argon2Params, "argon2Params");
        Objects.requireNonNull(encryptedDek, "encryptedDek");
        Objects.requireNonNull(wrappedDekIv, "wrappedDekIv");
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(UPDATE_WRAPPED_DEK)) {
            statement.setBytes(1, kdfSalt);
            statement.setString(2, argon2Params);
            statement.setBytes(3, encryptedDek);
            statement.setBytes(4, wrappedDekIv);
            statement.setLong(5, userId);
            return statement.executeUpdate() > 0;
        }
    }

    /**
     * Deletes a user; the v1 foreign keys cascade to their {@code vault_entries} and
     * {@code audit_logs} rows.
     *
     * @return {@code true} if a row was deleted
     */
    public boolean deleteById(long userId) throws SQLException {
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(DELETE_BY_ID)) {
            statement.setLong(1, userId);
            return statement.executeUpdate() > 0;
        }
    }

    private static User map(ResultSet resultSet) throws SQLException {
        return new User(
                resultSet.getLong("user_id"),
                resultSet.getString("username"),
                resultSet.getBytes("kdf_salt"),
                resultSet.getString("argon2_params"),
                resultSet.getBytes("encrypted_dek"),
                resultSet.getBytes("wrapped_dek_iv"),
                JdbcSupport.getInstant(resultSet, "created_at"),
                JdbcSupport.getInstant(resultSet, "updated_at"));
    }
}
