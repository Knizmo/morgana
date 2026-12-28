package com.morgana.ui.auditlog;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEvent;
import com.morgana.model.Category;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.AuthenticationFailedException;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.FxToolkit;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import javafx.scene.chart.LineChart;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DatePicker;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class AuditLogControllerTest {

    private static final String PASSWORD = "correct horse battery";

    @TempDir Path temp;
    private DatabaseConfig database;
    private VaultSessionManager session;
    private AuditService auditLog;

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @BeforeEach
    void openVault() throws Exception {
        FxToolkit.start();
        database = DatabaseConfig.forFile(temp.resolve("test.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(
                database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
        auditLog = new AuditService(database.dataSource());
        session.createVault("user", PASSWORD.toCharArray());
    }

    @AfterEach
    void closeVault() {
        session.close();
        database.close();
    }

    @Test
    void showsEventsWithServiceNamesAndTheScoreTrend() throws Exception {
        session.createEntry("Bank", "me", "secret-pw".toCharArray(), null, Category.LOGIN);
        long deleted = session.createEntry("Old", "me", "pw".toCharArray(), null, Category.LOGIN).entryId();
        session.deleteEntry(deleted);
        auditLog.recordAuditRun(session.vaultUser().orElseThrow().userId(), 63);

        StackPane screen = open();

        assertEquals(List.of("Health score 37 of 100", "", "An entry deleted since", "Bank", ""),
                column(screen, 2));
        LineChart<?, ?> chart = (LineChart<?, ?>) screen.lookup("#chart");
        assertEquals(1, chart.getData().get(0).getData().size());
        assertFalse(onFxThread(() -> screen.lookup("#alertLabel").isVisible()));
    }

    @Test
    void warnsAboutFailedUnlocksBeforeThisSession() throws Exception {
        session.lock();
        for (int i = 0; i < 2; i++) {
            assertThrows(AuthenticationFailedException.class,
                    () -> session.unlock("user", "wrong".toCharArray()));
        }
        session.unlock("user", PASSWORD.toCharArray());

        StackPane screen = open();

        Label alert = (Label) screen.lookup("#alertLabel");
        assertTrue(alert.isVisible());
        assertTrue(alert.getText().startsWith("2 failed unlocks"), alert.getText());
    }

    @Test
    void filtersByTypeAndDate() throws Exception {
        session.createEntry("Bank", "me", "pw".toCharArray(), null, Category.LOGIN);
        StackPane screen = open();
        assertEquals(2, column(screen, 1).size());

        @SuppressWarnings("unchecked")
        ComboBox<String> type = (ComboBox<String>) screen.lookup("#typeFilter");
        onFxThread(() -> {
            type.setValue("Entry added");
            return null;
        });
        assertEquals(List.of("Entry added"), column(screen, 1));

        onFxThread(() -> {
            type.setValue("All events");
            ((DatePicker) screen.lookup("#toDate")).setValue(LocalDate.now().minusDays(1));
            return null;
        });
        assertEquals(List.of(), column(screen, 1));
    }

    /** Opened through the navigator, which must hand the controller its audit service. */
    private StackPane open() throws Exception {
        StackPane content = new StackPane();
        onFxThread(() -> {
            new Navigator(content, session, auditLog).show(Route.AUDIT_LOG);
            return null;
        });
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (!onFxThread(() -> content.lookup("#report").isVisible())) {
            assertTrue(System.nanoTime() < deadline, "the audit log never appeared");
            Thread.sleep(20);
        }
        return content;
    }

    @SuppressWarnings("unchecked")
    private static List<String> column(StackPane screen, int index) throws Exception {
        return onFxThread(() -> {
            TableView<AuditEvent> table = (TableView<AuditEvent>) screen.lookup("#table");
            TableColumn<AuditEvent, String> column =
                    (TableColumn<AuditEvent, String>) table.getColumns().get(index);
            return table.getItems().stream().map(column::getCellData).toList();
        });
    }
}
