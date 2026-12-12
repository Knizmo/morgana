package com.morgana.dao;

import java.nio.file.Path;
import java.sql.SQLException;
import javax.sql.DataSource;

/**
 * Throwaway SQLite database for DAO tests: HikariCP pool from Issue #3 plus the real migrations.
 */
final class TestDatabase implements AutoCloseable {

    private final DatabaseConfig config;

    private TestDatabase(DatabaseConfig config) {
        this.config = config;
    }

    static TestDatabase create(Path directory) throws SQLException {
        DatabaseConfig config = DatabaseConfig.forFile(directory.resolve("morgana-test.db"));
        try {
            new MigrationRunner(config.dataSource()).migrate();
        } catch (SQLException e) {
            config.close();
            throw e;
        }
        return new TestDatabase(config);
    }

    DataSource dataSource() {
        return config.dataSource();
    }

    @Override
    public void close() {
        config.close();
    }
}
