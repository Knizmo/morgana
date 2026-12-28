package com.morgana.ui.dashboard;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.service.audit.AuditService;
import com.morgana.service.auditor.EntryRisk;
import com.morgana.service.auditor.PasswordClassifier;
import com.morgana.service.auditor.StrengthTier;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.FxToolkit;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.chart.PieChart;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class DashboardControllerTest {

    /** CRITICAL up to 4 characters, STRONG above, so fixtures choose their own tier. */
    private static final PasswordClassifier BY_LENGTH = features ->
            features.length() <= 4 ? StrengthTier.CRITICAL : StrengthTier.STRONG;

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
        session.createVault("user", "correct horse battery".toCharArray());
    }

    @AfterEach
    void closeVault() {
        session.close();
        database.close();
    }

    @Test
    void showsScoreChartAndQueueAndFollowsEntryChanges() throws Exception {
        long bad = add("Bank", "1234").entryId();
        add("Mail", "a-long-unique-password");

        Parent screen = open(() -> Optional.of(BY_LENGTH));
        waitUntilVisible(screen, "#report");

        assertEquals("50", text(screen, "#score"));
        PieChart chart = (PieChart) screen.lookup("#chart");
        assertEquals(4, chart.getData().size(), "one fixed slice per tier");
        assertEquals(1, chart.getData().get(0).getPieValue());
        assertEquals("1", text(screen, "#criticalCount"));
        TableView<?> queue = (TableView<?>) screen.lookup("#queue");
        assertEquals(1, queue.getItems().size());
        assertEquals("Bank", ((EntryRisk) queue.getItems().get(0)).serviceName());

        session.deleteEntry(bad);
        Parent reopened = open(() -> Optional.of(BY_LENGTH));
        waitUntilVisible(reopened, "#report");
        assertEquals("100", text(reopened, "#score"));
    }

    @Test
    void missingModelShowsAuditUnavailableAndLeavesTheVaultUsable() throws Exception {
        add("Mail", "a-long-unique-password");

        Parent screen = open(Optional::empty);
        waitUntilVisible(screen, "#messageBox");

        assertEquals("Audit unavailable", text(screen, "#messageTitle"));
        assertEquals(1, session.getEntries().size());
    }

    @Test
    void emptyVaultShowsAHintInsteadOfAPerfectScore() throws Exception {
        Parent screen = open(() -> Optional.of(BY_LENGTH));
        waitUntilVisible(screen, "#messageBox");

        assertEquals("Nothing to check yet", text(screen, "#messageTitle"));
    }

    @Test
    void resultOfAnAuditInterruptedByALockIsNotShown() throws Exception {
        add("Mail", "a-long-unique-password");
        CountDownLatch scoring = new CountDownLatch(1);
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        PasswordClassifier slow = features -> {
            scoring.countDown();
            try {
                locked.await();
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
            finished.countDown();
            return StrengthTier.STRONG;
        };

        Parent screen = open(() -> Optional.of(slow));
        scoring.await();
        session.lock();
        locked.countDown();
        finished.await();
        Thread.sleep(200); // let the callback reach the JavaFX thread

        assertFalse(onFxThread(() -> screen.lookup("#report").isVisible()));
        assertEquals(List.of(), savedRiskScores());
    }

    @Test
    void savesTheScoreOnlyWhenItChanges() throws Exception {
        long bad = add("Bank", "1234").entryId();
        add("Mail", "a-long-unique-password");

        waitUntilVisible(open(() -> Optional.of(BY_LENGTH)), "#report");
        waitUntilVisible(open(() -> Optional.of(BY_LENGTH)), "#report");
        assertEquals(List.of(50), savedRiskScores());

        session.deleteEntry(bad);
        waitUntilVisible(open(() -> Optional.of(BY_LENGTH)), "#report");
        assertEquals(List.of(0, 50), savedRiskScores());
    }

    private List<Integer> savedRiskScores() throws Exception {
        return auditLog.allEvents(session.vaultUser().orElseThrow().userId()).stream()
                .filter(event -> event.eventType() == AuditEventType.AUDIT_RUN)
                .map(event -> event.riskScore()).toList();
    }

    @Test
    void reasonsNameEveryProblem() {
        assertEquals("Weak, reused in 3 entries, 13 months old",
                DashboardController.reasons(risk(StrengthTier.WEAK, 3, 400)));
        assertEquals("Reused in 2 entries",
                DashboardController.reasons(risk(StrengthTier.STRONG, 2, 0)));
    }

    private static EntryRisk risk(StrengthTier tier, int reuse, long ageDays) {
        return new EntryRisk(1, "svc", Category.LOGIN, tier, reuse, ageDays, 1);
    }

    private com.morgana.model.DecryptedEntry add(String service, String password) throws Exception {
        return session.createEntry(service, "me", password.toCharArray(), null, Category.LOGIN);
    }

    private Parent open(Callable<Optional<? extends PasswordClassifier>> model) throws Exception {
        FXMLLoader loader = new FXMLLoader(DashboardController.class.getResource("dashboard.fxml"));
        loader.setControllerFactory(type -> new DashboardController(session, auditLog, model));
        return onFxThread(loader::load);
    }

    private static void waitUntilVisible(Parent screen, String selector) throws Exception {
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (!onFxThread(() -> screen.lookup(selector).isVisible())) {
            assertTrue(System.nanoTime() < deadline, selector + " never appeared");
            Thread.sleep(20);
        }
    }

    private static String text(Parent screen, String selector) throws Exception {
        return onFxThread(() -> ((Label) screen.lookup(selector)).getText());
    }
}
