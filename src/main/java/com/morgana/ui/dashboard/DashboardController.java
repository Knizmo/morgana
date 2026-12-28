package com.morgana.ui.dashboard;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.service.audit.AuditService;
import com.morgana.service.auditor.AuditReport;
import com.morgana.service.auditor.EntryRisk;
import com.morgana.service.auditor.PasswordClassifier;
import com.morgana.service.auditor.SecurityAuditorService;
import com.morgana.service.auditor.StrengthTier;
import com.morgana.service.auditor.WekaPasswordClassifier;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.chart.PieChart;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.Region;

/**
 * Controller for {@code dashboard/dashboard.fxml}: vault health score, strength chart and the
 * remediation queue (#16).
 *
 * <p>The audit runs in the background each time the screen opens. The shell rebuilds screens on
 * every visit, so entry changes made elsewhere always show up here. Only the {@link AuditReport}
 * reaches the UI, and it holds no password.
 */
public final class DashboardController {

    /** The model is slow to load and holds no user data, so it is loaded once per run. */
    private static final class Model {
        private static final Optional<WekaPasswordClassifier> CLASSIFIER =
                WekaPasswordClassifier.loadFromClasspath();
    }

    private final VaultSessionManager session;
    private final AuditService auditLog;
    private final Callable<Optional<? extends PasswordClassifier>> classifierLoader;

    @FXML private Node progress;
    @FXML private Node messageBox;
    @FXML private Label messageTitle;
    @FXML private Label messageText;

    @FXML private Node report;
    @FXML private Label score;
    @FXML private Label scoreLabel;
    @FXML private Label summary;
    @FXML private PieChart chart;
    @FXML private Label criticalCount;
    @FXML private Label weakCount;
    @FXML private Label moderateCount;
    @FXML private Label strongCount;

    @FXML private TableView<EntryRisk> queue;
    @FXML private TableColumn<EntryRisk, String> serviceColumn;
    @FXML private TableColumn<EntryRisk, StrengthTier> strengthColumn;
    @FXML private TableColumn<EntryRisk, String> reasonsColumn;

    /** Called by the {@link Navigator}; this screen has nowhere to navigate to. */
    public DashboardController(VaultSessionManager session, Navigator navigator,
            AuditService auditLog) {
        this(session, auditLog, () -> Model.CLASSIFIER);
    }

    /** For tests that need a missing or a predictable model. */
    DashboardController(VaultSessionManager session, AuditService auditLog,
            Callable<Optional<? extends PasswordClassifier>> classifierLoader) {
        this.session = Objects.requireNonNull(session, "session");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.classifierLoader = Objects.requireNonNull(classifierLoader, "classifierLoader");
    }

    @FXML
    private void initialize() {
        serviceColumn.setCellValueFactory(
                row -> new ReadOnlyStringWrapper(row.getValue().serviceName()));
        strengthColumn.setCellValueFactory(
                row -> new ReadOnlyObjectWrapper<>(row.getValue().tier()));
        strengthColumn.setCellFactory(column -> new TierCell());
        reasonsColumn.setCellValueFactory(
                row -> new ReadOnlyStringWrapper(reasons(row.getValue())));

        show(progress);
        BackgroundTasks.run(this::audit, this::showResult, error -> showUnavailable());
    }

    /** Runs in the background; empty means the AI model could not be loaded. */
    private Optional<AuditReport> audit() throws Exception {
        Optional<? extends PasswordClassifier> classifier = classifierLoader.call();
        if (classifier.isEmpty()) {
            return Optional.empty();
        }
        AuditReport result = new SecurityAuditorService(classifier.get()).audit(session.getEntries());
        recordScore(result);
        return Optional.of(result);
    }

    /**
     * Saves the score for the trend chart in the audit log (#20) as a risk score, 0 (healthy) to
     * 100. Opening the screen again on the same day with the same score adds nothing.
     */
    private void recordScore(AuditReport result) {
        if (result.ranked().isEmpty() || !session.isUnlocked()) {
            return; // nothing scored, or locked halfway through and scored wiped passwords
        }
        try {
            long userId = session.vaultUser().orElseThrow().userId();
            int riskScore = 100 - result.healthScore();
            Optional<AuditEvent> last = auditLog.allEvents(userId).stream()
                    .filter(event -> event.eventType() == AuditEventType.AUDIT_RUN)
                    .max(Comparator.comparingLong(AuditEvent::logId));
            ZoneId zone = ZoneId.systemDefault();
            boolean alreadySaved = last.isPresent()
                    && Objects.equals(last.get().riskScore(), riskScore)
                    && LocalDate.ofInstant(last.get().createdAt(), zone).equals(LocalDate.now(zone));
            if (!alreadySaved) {
                auditLog.recordAuditRun(userId, riskScore);
            }
        } catch (SQLException e) {
            // The user still gets the report; the trend chart just misses one point.
        }
    }

    private void showResult(Optional<AuditReport> result) {
        if (!session.isUnlocked()) {
            return; // locked during the audit: its passwords were wiped, so the result is worthless
        }
        if (result.isEmpty()) {
            showUnavailable();
        } else if (result.get().ranked().isEmpty()) {
            showMessage("Nothing to check yet", "Add passwords to your vault to see its health.");
        } else {
            showReport(result.get());
        }
    }

    private void showReport(AuditReport audit) {
        int health = audit.healthScore();
        score.setText(Integer.toString(health));
        scoreLabel.setText(health >= 80 ? "Good" : health >= 50 ? "Needs work" : "At risk");

        List<EntryRisk> urgent = audit.needingAttention();
        int total = audit.ranked().size();
        summary.setText(urgent.size() + " of " + total + (total == 1 ? " password needs" : " passwords need")
                + " attention, " + audit.reusedCount() + " reused");

        // One slice per tier, always in this order: dashboard.css colors slices by position.
        for (StrengthTier tier : StrengthTier.values()) {
            chart.getData().add(new PieChart.Data(name(tier), audit.count(tier)));
        }
        criticalCount.setText(Long.toString(audit.count(StrengthTier.CRITICAL)));
        weakCount.setText(Long.toString(audit.count(StrengthTier.WEAK)));
        moderateCount.setText(Long.toString(audit.count(StrengthTier.MODERATE)));
        strongCount.setText(Long.toString(audit.count(StrengthTier.STRONG)));

        queue.getItems().setAll(urgent);
        show(report);
    }

    private void showUnavailable() {
        showMessage("Audit unavailable",
                "The security check could not run. Your vault still works normally.");
    }

    private void showMessage(String title, String text) {
        messageTitle.setText(title);
        messageText.setText(text);
        show(messageBox);
    }

    private void show(Node visible) {
        for (Node node : List.of(progress, messageBox, report)) {
            node.setVisible(node == visible);
        }
    }

    /** Why an entry is in the queue, e.g. "Weak, reused in 3 entries, 13 months old". */
    static String reasons(EntryRisk risk) {
        List<String> reasons = new ArrayList<>();
        if (risk.isWeak()) {
            reasons.add(name(risk.tier()).toLowerCase(Locale.ROOT));
        }
        if (risk.isReused()) {
            reasons.add("reused in " + risk.reuseCount() + " entries");
        }
        if (risk.isOld()) {
            reasons.add(risk.passwordAgeDays() / 30 + " months old");
        }
        String text = String.join(", ", reasons);
        return text.isEmpty() ? text : Character.toUpperCase(text.charAt(0)) + text.substring(1);
    }

    private static String name(StrengthTier tier) {
        return switch (tier) {
            case CRITICAL -> "Critical";
            case WEAK -> "Weak";
            case MODERATE -> "Moderate";
            case STRONG -> "Strong";
        };
    }

    /** Colored dot plus the tier's name, so color is never the only signal. */
    private static final class TierCell extends TableCell<EntryRisk, StrengthTier> {

        @Override
        protected void updateItem(StrengthTier tier, boolean empty) {
            super.updateItem(tier, empty);
            if (empty || tier == null) {
                setText(null);
                setGraphic(null);
                return;
            }
            Region dot = new Region();
            dot.getStyleClass().addAll("tier-dot", "tier-" + tier.name().toLowerCase(Locale.ROOT));
            setText(name(tier));
            setGraphic(dot);
        }
    }
}
