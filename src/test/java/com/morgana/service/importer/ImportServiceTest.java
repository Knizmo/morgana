package com.morgana.service.importer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.importer.ImportService.Match;
import com.morgana.service.session.VaultLockedException;
import com.morgana.service.session.VaultSessionManager;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ImportServiceTest {

    @TempDir Path temp;
    private DatabaseConfig database;
    private VaultSessionManager session;
    private AuditService audit;
    private ImportService importer;

    @BeforeEach
    void openVault() throws Exception {
        database = DatabaseConfig.forFile(temp.resolve("test.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(
                database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
        session.createVault("user", "correct horse battery".toCharArray());
        audit = new AuditService(database.dataSource());
        importer = new ImportService(session, audit);
    }

    @AfterEach
    void closeVault() {
        session.close();
        database.close();
    }

    @Test
    void savesNewAndSimilarEntriesButNeverDuplicates() throws Exception {
        session.createEntry("Bank", "me", "one".toCharArray(), null, Category.LOGIN);
        ParsedExport export = export("Bank", "one", "bank", "two", "Shop", "x", "Shop", "x", "Shop", "y");

        assertEquals(List.of(Match.DUPLICATE, Match.SIMILAR, Match.NEW, Match.DUPLICATE, Match.SIMILAR),
                importer.compare(export));
        assertEquals(3, importer.save(export));
        assertEquals(4, session.getEntries().size());
        assertEquals(1, importEvents());
    }

    @Test
    void importingTheSameFileAgainAddsNothing() throws Exception {
        assertEquals(2, importer.save(export("Bank", "one", "Shop", "x")));
        assertEquals(0, importer.save(export("Bank", "one", "Shop", "x")));

        assertEquals(2, session.getEntries().size());
        assertEquals(1, importEvents());
    }

    @Test
    void savesNothingWhenOneEntryFails() throws Exception {
        try (var connection = database.dataSource().getConnection();
                var statement = connection.createStatement()) {
            statement.execute("CREATE TRIGGER fail_second BEFORE INSERT ON vault_entries"
                    + " WHEN (SELECT COUNT(*) FROM vault_entries) = 1"
                    + " BEGIN SELECT RAISE(ABORT, 'test'); END");
        }

        assertThrows(SQLException.class, () -> importer.save(export("Bank", "one", "Shop", "x")));

        assertEquals(0, session.getEntries().size());
        assertEquals(0, importEvents());
    }

    @Test
    void refusesALockedVault() throws Exception {
        ParsedExport export = export("Bank", "one");
        session.lock();
        assertThrows(VaultLockedException.class, () -> importer.save(export));
    }

    private long importEvents() throws SQLException {
        return audit.allEvents(session.vaultUser().orElseThrow().userId()).stream()
                .filter(event -> event.eventType() == AuditEventType.IMPORT).count();
    }

    private static ParsedExport export(String... servicesAndPasswords) throws Exception {
        ParsedExport export = new ParsedExport(ImportFormat.CHROME_CSV);
        for (int i = 0; i < servicesAndPasswords.length; i += 2) {
            export.add("Line", servicesAndPasswords[i], "", "me",
                    servicesAndPasswords[i + 1].toCharArray(), new char[0], Category.LOGIN, null);
        }
        return export;
    }
}
