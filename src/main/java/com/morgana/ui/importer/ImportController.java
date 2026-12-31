package com.morgana.ui.importer;

import com.morgana.service.audit.AuditService;
import com.morgana.service.importer.ExportParser;
import com.morgana.service.importer.ImportService;
import com.morgana.service.importer.ImportService.Match;
import com.morgana.service.importer.InvalidImportException;
import com.morgana.service.importer.ParsedExport;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.value.ChangeListener;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.FileChooser;

/**
 * Controller for {@code importer/import.fxml}: choose a file, check the preview, import (#38).
 *
 * <p>The preview never shows passwords. The export is wiped after the import, on cancel, when the
 * vault locks and when the user leaves the screen.
 */
public final class ImportController {

    private static final int MAX_PROBLEMS_SHOWN = 4;

    /** One line of the preview; holds no secret. */
    record Line(String service, String username, String type, Match match) {
    }

    private record Preview(ParsedExport export, List<Line> lines) {
    }

    private final VaultSessionManager session;
    private final Navigator navigator;
    private final ImportService importer;

    @FXML private Node choosePane;
    @FXML private Label errorLabel;
    @FXML private Node progress;

    @FXML private Node previewPane;
    @FXML private Label summaryLabel;
    @FXML private Label problemsLabel;
    @FXML private TableView<Line> table;
    @FXML private TableColumn<Line, String> serviceColumn;
    @FXML private TableColumn<Line, String> usernameColumn;
    @FXML private TableColumn<Line, String> typeColumn;
    @FXML private TableColumn<Line, String> matchColumn;
    @FXML private Button importButton;

    @FXML private Node donePane;
    @FXML private Label doneLabel;
    @FXML private Label deleteLabel;

    private final Runnable lockListener = () -> Platform.runLater(this::leave);
    private final ChangeListener<Route> routeListener = (route, old, now) -> {
        if (now != Route.IMPORT) {
            leave();
        }
    };

    // Only touched on the JavaFX thread.
    private Path file;
    private ParsedExport export;
    private boolean left;

    public ImportController(VaultSessionManager session, Navigator navigator, AuditService audit) {
        this.session = Objects.requireNonNull(session, "session");
        this.navigator = Objects.requireNonNull(navigator, "navigator");
        this.importer = new ImportService(session, audit);
    }

    @FXML
    private void initialize() {
        serviceColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(row.getValue().service()));
        usernameColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(row.getValue().username()));
        typeColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(row.getValue().type()));
        matchColumn.setCellValueFactory(row -> new ReadOnlyStringWrapper(
                switch (row.getValue().match()) {
                    case NEW -> "New";
                    case SIMILAR -> "New, same login exists";
                    case DUPLICATE -> "Already saved, skipped";
                }));
        session.addLockListener(lockListener);
        navigator.currentRouteProperty().addListener(routeListener);
        showError(null);
        show(choosePane);
    }

    @FXML
    private void onChoose() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Choose an export file");
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Export files (CSV, JSON)", "*.csv", "*.json"));
        File chosen = chooser.showOpenDialog(choosePane.getScene().getWindow());
        if (chosen != null) {
            open(chosen.toPath());
        }
    }

    /** Reads the file and shows the preview. */
    void open(Path chosen) {
        if (left) {
            return; // the vault locked while the file chooser was open
        }
        file = chosen;
        showError(null);
        show(progress);
        BackgroundTasks.run(() -> read(chosen), this::showPreview, error -> {
            showError(error instanceof InvalidImportException invalid
                    ? invalid.getMessage() : "The file could not be read.");
            show(choosePane);
        });
    }

    /** Runs in the background. */
    private Preview read(Path chosen) throws Exception {
        ParsedExport parsed = ExportParser.parse(chosen);
        try {
            List<Match> matches = importer.compare(parsed);
            List<Line> lines = new ArrayList<>();
            for (int i = 0; i < matches.size(); i++) {
                var entry = parsed.entries().get(i);
                String type = switch (entry.category()) {
                    case LOGIN -> "Login";
                    case CARD -> "Card";
                    case NOTE -> "Note";
                    case API_KEY -> "API key";
                };
                lines.add(new Line(entry.serviceName(), entry.username(), type, matches.get(i)));
            }
            return new Preview(parsed, lines);
        } catch (Exception e) {
            parsed.close();
            throw e;
        }
    }

    private void showPreview(Preview preview) {
        if (left) {
            preview.export().close();
            return;
        }
        export = preview.export();
        List<Match> matches = preview.lines().stream().map(Line::match).toList();
        int duplicates = Collections.frequency(matches, Match.DUPLICATE);
        int similar = Collections.frequency(matches, Match.SIMILAR);
        int toAdd = matches.size() - duplicates;

        summaryLabel.setText(export.format().label() + ": " + entries(toAdd) + " to import"
                + (duplicates > 0 ? ", " + duplicates + " already saved" : "") + "."
                + (similar > 0 ? "\n" + entries(similar) + " with a service and username you already"
                        + " have, but different details. Both versions are kept." : ""));
        List<ParsedExport.Problem> problems = export.problems();
        problemsLabel.setText("Not imported: " + problems.stream().limit(MAX_PROBLEMS_SHOWN)
                .map(problem -> problem.where() + ", " + problem.reason())
                .collect(Collectors.joining("; "))
                + (problems.size() > MAX_PROBLEMS_SHOWN
                        ? "; and " + (problems.size() - MAX_PROBLEMS_SHOWN) + " more" : "") + ".");
        problemsLabel.setVisible(!problems.isEmpty());
        problemsLabel.setManaged(!problems.isEmpty());

        table.getItems().setAll(preview.lines());
        importButton.setText("Import " + entries(toAdd));
        importButton.setDisable(toAdd == 0);
        show(previewPane);
    }

    @FXML
    private void onImport() {
        ParsedExport importing = export;
        export = null; // the background task owns it now, and wipes it when it ends
        table.getItems().clear();
        show(progress);
        BackgroundTasks.run(() -> {
            try (importing) {
                return importer.save(importing);
            }
        }, this::showDone, error -> {
            showError("The passwords could not be saved. You can safely try again:"
                    + " entries that are already saved are skipped.");
            show(choosePane);
        });
    }

    private void showDone(int added) {
        doneLabel.setText(entries(added) + " imported.");
        deleteLabel.setText("Now delete the export file: anyone who opens it can read your passwords."
                + " Then empty the Recycle Bin.\n" + file.toAbsolutePath());
        show(donePane);
    }

    @FXML
    private void onCancel() {
        wipe();
        show(choosePane);
    }

    @FXML
    private void onOpenVault() {
        navigator.show(Route.VAULT);
    }

    /** The vault locked or another screen was opened: this one is gone for good. */
    private void leave() {
        left = true;
        wipe();
        session.removeLockListener(lockListener);
        navigator.currentRouteProperty().removeListener(routeListener);
    }

    private void wipe() {
        table.getItems().clear();
        if (export != null) {
            export.close();
            export = null;
        }
    }

    private static String entries(int count) {
        return count == 1 ? "1 entry" : count + " entries";
    }

    private void showError(String message) {
        errorLabel.setText(message);
        errorLabel.setVisible(message != null);
        errorLabel.setManaged(message != null);
    }

    private void show(Node visible) {
        for (Node node : List.of(choosePane, progress, previewPane, donePane)) {
            node.setVisible(node == visible);
            node.setManaged(node == visible);
        }
    }
}
