package com.morgana.dao;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * Owns the HikariCP pool over a single SQLite database file.
 *
 * <p>SQLite is single-writer: the pool is capped at one connection so writes never collide. Every
 * pooled connection has {@code PRAGMA foreign_keys = ON} applied on creation; WAL mode is a
 * persistent property of the database file and is enabled (and verified) once when the pool is
 * created. Both pragmas are re-verified before this instance is handed out.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class DatabaseConfig implements AutoCloseable {

    /** SQLite JDBC driver class. */
    public static final String SQLITE_DRIVER = "org.sqlite.JDBC";

    private static final String POOL_NAME = "morgana-sqlite";
    private static final int MAX_POOL_SIZE = 1;
    private static final long CONNECTION_TIMEOUT_MS = 30_000L;

    private final Path databaseFile;
    private final HikariDataSource dataSource;

    private DatabaseConfig(Path databaseFile, HikariDataSource dataSource) {
        this.databaseFile = databaseFile;
        this.dataSource = dataSource;
    }

    /**
     * Creates a pool for the given SQLite database file, opening (and initializing) the file if it
     * does not exist yet.
     *
     * @param databaseFile path to the SQLite file; the parent directory must exist
     * @return a live pool with WAL and foreign-key enforcement verified
     */
    public static DatabaseConfig forFile(Path databaseFile) {
        Objects.requireNonNull(databaseFile, "databaseFile");
        Path absolute = databaseFile.toAbsolutePath();

        HikariConfig config = new HikariConfig();
        config.setPoolName(POOL_NAME);
        config.setDriverClassName(SQLITE_DRIVER);
        config.setJdbcUrl("jdbc:sqlite:" + absolute);
        config.setMaximumPoolSize(MAX_POOL_SIZE);
        config.setMinimumIdle(MAX_POOL_SIZE);
        config.setConnectionTimeout(CONNECTION_TIMEOUT_MS);
        // Applied to every new pooled connection. SQLite defaults this off, which would silently
        // disable ON DELETE CASCADE / SET NULL.
        config.setConnectionInitSql("PRAGMA foreign_keys = ON");

        HikariDataSource dataSource = new HikariDataSource(config);
        try {
            DatabaseConfig database = new DatabaseConfig(absolute, dataSource);
            database.enableWriteAheadLogging();
            database.verifyPragmas();
            return database;
        } catch (SQLException | IllegalStateException e) {
            dataSource.close();
            throw new IllegalStateException(
                    "Could not initialize SQLite database at " + absolute, e);
        }
    }

    /** Pool-backed connection; callers close it (try-with-resources) to return it to the pool. */
    public Connection getConnection() throws SQLException {
        return dataSource.getConnection();
    }

    /** Underlying data source, for components that need it (e.g. the migration runner). */
    public DataSource dataSource() {
        return dataSource;
    }

    /** Absolute path of the SQLite file backing this pool. */
    public Path databaseFile() {
        return databaseFile;
    }

    private void enableWriteAheadLogging() throws SQLException {
        // journal_mode is persisted in the database file, so setting it once is enough; unlike
        // foreign_keys it is not connection-scoped. Result row carries the resulting mode.
        try (Connection connection = dataSource.getConnection();
                Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode = WAL");
        }
    }

    private void verifyPragmas() throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            int foreignKeys = queryInt(connection, "PRAGMA foreign_keys");
            if (foreignKeys != 1) {
                throw new IllegalStateException("PRAGMA foreign_keys is not active");
            }
            String journalMode = queryString(connection, "PRAGMA journal_mode");
            if (!"wal".equalsIgnoreCase(journalMode)) {
                throw new IllegalStateException(
                        "PRAGMA journal_mode is '" + journalMode + "', expected 'wal'");
            }
        }
    }

    private static int queryInt(Connection connection, String pragma) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(pragma)) {
            return resultSet.next() ? resultSet.getInt(1) : Integer.MIN_VALUE;
        }
    }

    private static String queryString(Connection connection, String pragma) throws SQLException {
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(pragma)) {
            return resultSet.next() ? resultSet.getString(1) : null;
        }
    }

    /** Closes the pool and all its connections. */
    @Override
    public void close() {
        dataSource.close();
    }
}
