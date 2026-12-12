package com.morgana.dao;

import java.io.IOException;
import java.io.InputStream;
import java.net.JarURLConnection;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.sql.DataSource;

/**
 * Minimal forward-only migration runner for the {@code db/migration/V*__*.sql} scripts.
 *
 * <p>Scripts are discovered on the classpath, ordered by numeric version, and applied one at a
 * time in a JDBC transaction. Each applied version is recorded in {@code schema_version}, so reruns
 * apply only pending scripts.
 *
 * <p>Limitation (intentional, keeps the parser minimal): migration scripts contain DDL only — a
 * literal semicolon inside a string value would be split incorrectly.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class MigrationRunner {

    static final String MIGRATION_DIRECTORY = "db/migration";
    private static final Pattern SCRIPT_NAME =
            Pattern.compile("^V(\\d+)__([A-Za-z0-9_-]+)\\.sql$");

    private final DataSource dataSource;

    public MigrationRunner(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    /**
     * Applies all pending migrations.
     *
     * @return number of scripts applied by this call
     * @throws SQLException if a migration fails; the failing script is rolled back
     */
    public int migrate() throws SQLException {
        List<Migration> migrations = discoverMigrations();
        try (Connection connection = dataSource.getConnection()) {
            createSchemaVersionTable(connection);
            Set<Integer> applied = loadAppliedVersions(connection);
            int appliedCount = 0;
            for (Migration migration : migrations) {
                if (applied.contains(migration.version())) {
                    continue;
                }
                apply(connection, migration);
                appliedCount++;
            }
            return appliedCount;
        }
    }

    /** @return versions currently recorded in {@code schema_version}, ascending */
    public List<Integer> appliedVersions() throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            createSchemaVersionTable(connection);
            return new ArrayList<>(loadAppliedVersions(connection));
        }
    }

    private static void createSchemaVersionTable(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE IF NOT EXISTS schema_version (
                        version     INTEGER PRIMARY KEY,
                        script_name TEXT      NOT NULL,
                        applied_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )""");
        }
    }

    private static Set<Integer> loadAppliedVersions(Connection connection) throws SQLException {
        Set<Integer> versions = new HashSet<>();
        try (Statement statement = connection.createStatement();
                ResultSet resultSet = statement.executeQuery(
                        "SELECT version FROM schema_version")) {
            while (resultSet.next()) {
                versions.add(resultSet.getInt(1));
            }
        }
        return versions;
    }

    private static void apply(Connection connection, Migration migration) throws SQLException {
        boolean previousAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            try (Statement statement = connection.createStatement()) {
                for (String sql : splitStatements(migration.script())) {
                    statement.execute(sql);
                }
            }
            try (PreparedStatement record = connection.prepareStatement(
                    "INSERT INTO schema_version (version, script_name) VALUES (?, ?)")) {
                record.setInt(1, migration.version());
                record.setString(2, migration.scriptName());
                record.executeUpdate();
            }
            connection.commit();
        } catch (SQLException e) {
            connection.rollback();
            throw new SQLException("Migration failed: " + migration.scriptName(), e);
        } finally {
            connection.setAutoCommit(previousAutoCommit);
        }
    }

    /** Splits a DDL script on semicolons after dropping {@code --} line comments. */
    static List<String> splitStatements(String script) {
        StringBuilder withoutComments = new StringBuilder();
        for (String line : script.split("\\R")) {
            if (line.strip().startsWith("--")) {
                continue;
            }
            withoutComments.append(line).append('\n');
        }
        List<String> statements = new ArrayList<>();
        for (String part : withoutComments.toString().split(";")) {
            String sql = part.strip();
            if (!sql.isEmpty()) {
                statements.add(sql);
            }
        }
        return statements;
    }

    static List<Migration> discoverMigrations() {
        TreeMap<Integer, Migration> byVersion = new TreeMap<>();
        ClassLoader classLoader = MigrationRunner.class.getClassLoader();
        try {
            Enumeration<URL> roots = classLoader.getResources(MIGRATION_DIRECTORY);
            while (roots.hasMoreElements()) {
                URL root = roots.nextElement();
                if ("file".equals(root.getProtocol())) {
                    collectFromDirectory(Path.of(root.toURI()), byVersion);
                } else if ("jar".equals(root.getProtocol())) {
                    collectFromJar(root, byVersion);
                }
            }
        } catch (IOException | URISyntaxException e) {
            throw new IllegalStateException("Failed to discover migrations", e);
        }
        return List.copyOf(byVersion.values());
    }

    private static void collectFromDirectory(Path directory, TreeMap<Integer, Migration> target)
            throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            files.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().endsWith(".sql"))
                    .forEach(path -> {
                        try {
                            add(target, path.getFileName().toString(),
                                    Files.readString(path, StandardCharsets.UTF_8));
                        } catch (IOException e) {
                            throw new IllegalStateException("Cannot read " + path, e);
                        }
                    });
        }
    }

    private static void collectFromJar(URL root, TreeMap<Integer, Migration> target)
            throws IOException {
        JarURLConnection connection = (JarURLConnection) root.openConnection();
        try (JarFile jarFile = connection.getJarFile()) {
            List<JarEntry> entries = jarFile.stream()
                    .filter(entry -> !entry.isDirectory())
                    .filter(entry -> entry.getName().startsWith(MIGRATION_DIRECTORY + "/"))
                    .filter(entry -> entry.getName().endsWith(".sql"))
                    .toList();
            for (JarEntry entry : entries) {
                try (InputStream input = jarFile.getInputStream(entry)) {
                    String scriptName = Path.of(entry.getName()).getFileName().toString();
                    add(target, scriptName,
                            new String(input.readAllBytes(), StandardCharsets.UTF_8));
                }
            }
        }
    }

    private static void add(TreeMap<Integer, Migration> target, String scriptName, String script) {
        Matcher matcher = SCRIPT_NAME.matcher(scriptName);
        if (!matcher.matches()) {
            return;
        }
        int version = Integer.parseInt(matcher.group(1));
        Migration migration = new Migration(version, scriptName, script);
        if (target.putIfAbsent(version, migration) != null) {
            throw new IllegalStateException("Duplicate migration version " + version
                    + ": " + target.get(version).scriptName() + " and " + scriptName);
        }
    }

    /** One discovered migration script. */
    record Migration(int version, String scriptName, String script) {
    }
}
