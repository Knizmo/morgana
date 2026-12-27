package com.morgana.ui.auditlog;

import com.morgana.model.AuditEvent;
import com.morgana.model.AuditEventType;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.audit.AuditService;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.stream.Collectors;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DatePicker;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.Tooltip;
import javafx.util.Duration;
import javafx.util.StringConverter;

/**
 * Controller for {@code auditlog/audit-log.fxml}: security alerts, the health score over time and
 * the filterable event history (#20).
 *
 * <p>Events come from {@link AuditService} only. They hold no names, so the service name of an
 * entry is looked up in the unlocked session; the screen is discarded when the vault locks.
 */
public final class AuditLogController {

    private static final String ALL_EVENTS = "All events";
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("MMM d", Locale.ENGLISH);
    private static final int MAX_DAY_LABELS = 6;

    /** What the background task hands to the UI. */
    private record History(List<AuditEvent> events, Map<Long, String> serviceNames) {
    }

    private final VaultSessionManager session;
    private final AuditService auditLog;
    private final ZoneId zone = ZoneId.systemDefault();

    private final ObservableList<AuditEvent> events = FXCollections.observableArrayList();
    private final FilteredList<AuditEvent> shown = new FilteredList<>(events);
    private Map<Long, String> serviceNames = Map.of();

    @FXML private Node progress;
    @FXML private Label errorLabel;
    @FXML private Node report;
    @FXML private Label alertLabel;

    @FXML private LineChart<Number, Number> chart;
    @FXML private NumberAxis dayAxis;
    @FXML private Label chartHint;

    @FXML private ComboBox<String> typeFilter;
    @FXML private DatePicker fromDate;
    @FXML private DatePicker toDate;
    @FXML private Label countLabel;

    @FXML private TableView<AuditEvent> table;
    @FXML private TableColumn<AuditEvent, String> timeColumn;
    @FXML private TableColumn<AuditEvent, String> eventColumn;
    @FXML private TableColumn<AuditEvent, String> detailsColumn;

    /** Called by the {@link Navigator}; this screen has nowhere to navigate to. */
    public AuditLogController(VaultSessionManager session, Navigator navigator, AuditService auditLog) {
        this.session = Objects.requireNonNull(session, "session");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
    }

    @FXML
    private void initialize() {
        timeColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(
                TIME.format(row.getValue().createdAt().atZone(zone))));
        eventColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(
                AuditHistory.label(row.getValue().eventType())));
        detailsColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(details(row.getValue())));
        table.setItems(shown);

        typeFilter.valueProperty().addListener(change -> applyFilter());
        fromDate.valueProperty().addListener(change -> applyFilter());
        toDate.valueProperty().addListener(change -> applyFilter());
        dayAxis.setTickLabelFormatter(new DayLabels());

        show(progress);
        BackgroundTasks.run(this::load, this::showHistory, error -> show(errorLabel));
    }

    /** Runs in the background. */
    private History load() throws SQLException {
        long userId = session.vaultUser().orElseThrow().userId();
        Map<Long, String> names = session.getEntries().stream()
                .collect(Collectors.toMap(DecryptedEntry::entryId, DecryptedEntry::serviceName));
        return new History(AuditHistory.newestFirst(auditLog.allEvents(userId)), names);
    }

    private void showHistory(History history) {
        if (!session.isUnlocked()) {
            return; // locked while loading: this screen is already gone
        }
        serviceNames = history.serviceNames();
        events.setAll(history.events());

        showAlerts(AuditHistory.alerts(history.events()));
        showTrend(AuditHistory.dailyHealth(history.events(), zone));

        List<String> types = new ArrayList<>();
        types.add(ALL_EVENTS);
        for (AuditEventType type : AuditEventType.values()) {
            if (history.events().stream().anyMatch(event -> event.eventType() == type)) {
                types.add(AuditHistory.label(type));
            }
        }
        typeFilter.getItems().setAll(types);
        typeFilter.setValue(ALL_EVENTS);
        applyFilter();
        show(report);
    }

    private void showAlerts(AuditHistory.Alerts alerts) {
        List<String> lines = new ArrayList<>();
        if (alerts.tamperEvents() > 0) {
            lines.add("The vault file was found damaged or modified since your previous unlock."
                    + " Someone may have changed it outside Morgana.");
        }
        if (alerts.failedUnlocks() > 0) {
            lines.add(alerts.failedUnlocks()
                    + (alerts.failedUnlocks() == 1 ? " failed unlock" : " failed unlocks")
                    + " since your previous unlock. If this was not you, someone may be trying"
                    + " to get in.");
        }
        alertLabel.setText(String.join("\n", lines));
        alertLabel.setVisible(!lines.isEmpty());
        alertLabel.setManaged(!lines.isEmpty());
    }

    private void showTrend(SortedMap<LocalDate, Integer> scores) {
        chart.setVisible(!scores.isEmpty());
        chartHint.setVisible(scores.isEmpty());
        if (scores.isEmpty()) {
            return;
        }
        // One empty day on each side, so the first and last points are not cut in half.
        long first = scores.firstKey().toEpochDay() - 1;
        long last = scores.lastKey().toEpochDay() + 1;
        dayAxis.setLowerBound(first);
        dayAxis.setUpperBound(last);
        dayAxis.setTickUnit(Math.max(1, Math.ceil((last - first) / (double) MAX_DAY_LABELS)));

        XYChart.Series<Number, Number> series = new XYChart.Series<>();
        scores.forEach((day, score) ->
                series.getData().add(new XYChart.Data<>(day.toEpochDay(), score)));
        chart.getData().add(series);
        for (XYChart.Data<Number, Number> point : series.getData()) {
            Tooltip tooltip = new Tooltip(
                    LocalDate.ofEpochDay(point.getXValue().longValue()) + ": " + point.getYValue() + " / 100");
            tooltip.setShowDelay(Duration.millis(100));
            Tooltip.install(point.getNode(), tooltip);
        }
    }

    private void applyFilter() {
        String type = typeFilter.getValue();
        LocalDate from = fromDate.getValue();
        LocalDate to = toDate.getValue();
        shown.setPredicate(event -> {
            LocalDate day = LocalDate.ofInstant(event.createdAt(), zone);
            return (type == null || type.equals(ALL_EVENTS)
                            || type.equals(AuditHistory.label(event.eventType())))
                    && (from == null || !day.isBefore(from))
                    && (to == null || !day.isAfter(to));
        });
        countLabel.setText(shown.size() + " of " + events.size());
    }

    @FXML
    private void onClearFilter() {
        typeFilter.setValue(ALL_EVENTS);
        fromDate.setValue(null);
        toDate.setValue(null);
    }

    private String details(AuditEvent event) {
        return switch (event.eventType()) {
            case AUDIT_RUN -> event.riskScore() == null
                    ? "" : "Health score " + (100 - event.riskScore()) + " of 100";
            // Deleting an entry clears its id from the log, so its name is no longer known.
            case CREATE_ENTRY, UPDATE_ENTRY, REVEAL_PASSWORD, COPY_PASSWORD ->
                    serviceNames.getOrDefault(event.entryId() == null ? -1L : event.entryId(),
                            "An entry deleted since");
            default -> "";
        };
    }

    private void show(Node visible) {
        for (Node node : List.of(progress, errorLabel, report)) {
            node.setVisible(node == visible);
        }
    }

    /** Shows the axis numbers, which are days since 1970, as dates. */
    private static final class DayLabels extends StringConverter<Number> {

        @Override
        public String toString(Number epochDay) {
            return DAY.format(LocalDate.ofEpochDay(epochDay.longValue()));
        }

        @Override
        public Number fromString(String text) {
            throw new UnsupportedOperationException("axis labels are never parsed");
        }
    }
}
