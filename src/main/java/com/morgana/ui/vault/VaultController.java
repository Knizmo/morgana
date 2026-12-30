package com.morgana.ui.vault;

import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.session.ClipboardService;
import com.morgana.service.session.PasswordGenerator;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.sql.SQLException;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.value.ChangeListener;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.geometry.Insets;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

/**
 * Controller for {@code vault/vault.fxml}: the Vault Manager.
 *
 * <p>Table of entries with a live search filter, category filter + counts backed by the owner-scoped
 * DAO queries from #36 (through {@link VaultSessionManager}), and a detail drawer where passwords
 * are masked until the user explicitly reveals them. Add/edit/delete dialogs call the session on
 * background tasks; the table and detail drawer are cleared in memory when the vault locks.
 *
 * <p>Security: service names/usernames/notes become plain Strings only where JavaFX controls need
 * them; passwords stay in {@code char[]} until a field or label requires a String, and the dialog
 * password fields and temporary arrays are wiped immediately after use. Error messages are generic
 * and never show exception details.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class VaultController {

    private static final String MASK = "••••••••";
    private static final DateTimeFormatter TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    private final VaultSessionManager session;
    private final Navigator navigator;
    private final ClipboardService clipboard;
    private final PasswordGenerator passwordGenerator = new PasswordGenerator();

    @FXML private TextField searchField;
    @FXML private HBox categoryBar;
    @FXML private Button addButton;
    @FXML private ProgressIndicator progress;
    @FXML private Label statusLabel;
    @FXML private Label toastLabel;

    @FXML private TableView<DecryptedEntry> entriesTable;
    @FXML private TableColumn<DecryptedEntry, String> serviceColumn;
    @FXML private TableColumn<DecryptedEntry, String> usernameColumn;
    @FXML private TableColumn<DecryptedEntry, String> categoryColumn;
    @FXML private TableColumn<DecryptedEntry, String> updatedColumn;

    @FXML private VBox detailPane;
    @FXML private Label detailService;
    @FXML private Label detailUsername;
    @FXML private Label detailPassword;
    @FXML private CheckBox revealToggle;
    @FXML private Label detailNotes;
    @FXML private Label detailCategory;
    @FXML private Label detailUpdated;
    @FXML private Button editButton;
    @FXML private Button deleteButton;
    @FXML private Button copyUsernameButton;
    @FXML private Button copyPasswordButton;

    private final ObservableList<DecryptedEntry> allEntries = FXCollections.observableArrayList();
    private final FilteredList<DecryptedEntry> filtered = new FilteredList<>(allEntries, e -> true);
    private final Map<Category, ToggleButton> categoryButtons = new LinkedHashMap<>();

    private ToggleButton allCategoryButton;
    private Category selectedFilter;
    private Runnable lockListener;
    private ChangeListener<Route> routeListener;
    private final List<OpenDialog> openDialogs = new ArrayList<>();
    private boolean detached;
    private int loadSequence;
    private boolean busy;
    private Timeline toastTimeline;
    private String toastWhat;

    public VaultController(VaultSessionManager session, Navigator navigator) {
        this(session, navigator, new ClipboardService(session));
    }

    /** Package-private for tests that supply a fake clipboard. */
    VaultController(VaultSessionManager session, Navigator navigator, ClipboardService clipboard) {
        this.session = Objects.requireNonNull(session, "session");
        this.navigator = Objects.requireNonNull(navigator, "navigator");
        this.clipboard = Objects.requireNonNull(clipboard, "clipboard");
    }

    @FXML
    private void initialize() {
        serviceColumn.setCellValueFactory(
                cell -> new ReadOnlyStringWrapper(cell.getValue().serviceName()));
        usernameColumn.setCellValueFactory(
                cell -> new ReadOnlyStringWrapper(cell.getValue().username()));
        categoryColumn.setCellValueFactory(
                cell -> new ReadOnlyStringWrapper(cell.getValue().category().name()));
        updatedColumn.setCellValueFactory(
                cell -> new ReadOnlyStringWrapper(TIME_FORMAT.format(cell.getValue().updatedAt())));
        entriesTable.setItems(filtered);

        entriesTable.getSelectionModel().selectedItemProperty().addListener((obs, old, now) -> {
            revealToggle.setSelected(false);
            showDetail(now);
        });
        searchField.textProperty().addListener((obs, old, now) -> applySearchFilter(now));

        buildCategoryButtons();
        clipboard.start();

        lockListener = () -> Platform.runLater(this::onVaultLocked);
        routeListener = (obs, oldRoute, newRoute) -> {
            if (newRoute != Route.VAULT) {
                clearSensitiveState();
                detach();
            }
        };
        session.addLockListener(lockListener);
        navigator.currentRouteProperty().addListener(routeListener);

        setBusy(false);
        showDetail(null);
        loadEntries(null);
    }

    // --- Loading and filtering -------------------------------------------------------------

    private void loadEntries(Category filter) {
        final int token = ++loadSequence;
        setBusy(true);
        BackgroundTasks.run(() -> {
            List<DecryptedEntry> entries = filter == null
                    ? session.getEntries()
                    : session.getEntriesByCategory(filter);
            Map<Category, Long> counts = session.countEntriesByCategory();
            return new LoadResult(token, entries, counts);
        }, result -> {
            if (result.token() != loadSequence) {
                return; // a newer load superseded this one
            }
            setBusy(false);
            DecryptedEntry previouslySelected = entriesTable.getSelectionModel().getSelectedItem();
            long selectedId = previouslySelected == null ? -1 : previouslySelected.entryId();
            allEntries.setAll(result.entries());
            updateCategoryCounts(result.counts());
            reselect(selectedId);
            clearStatus();
        }, error -> {
            if (token != loadSequence) {
                return;
            }
            setBusy(false);
            allEntries.clear();
            showDetail(null);
            showStatus("Could not load the vault.");
        });
    }

    private void reselect(long entryId) {
        if (entryId >= 0) {
            for (DecryptedEntry entry : allEntries) {
                if (entry.entryId() == entryId) {
                    entriesTable.getSelectionModel().select(entry);
                    return;
                }
            }
        }
        entriesTable.getSelectionModel().clearSelection();
        showDetail(null);
    }

    private void buildCategoryButtons() {
        ToggleGroup group = new ToggleGroup();
        allCategoryButton = new ToggleButton("All");
        allCategoryButton.setMnemonicParsing(false);
        allCategoryButton.setToggleGroup(group);
        allCategoryButton.setSelected(true);
        allCategoryButton.setOnAction(event -> {
            allCategoryButton.setSelected(true);
            selectedFilter = null;
            loadEntries(null);
        });
        categoryBar.getChildren().add(allCategoryButton);
        for (Category category : Category.values()) {
            ToggleButton button = new ToggleButton(category.name());
            button.setMnemonicParsing(false);
            button.setToggleGroup(group);
            button.setOnAction(event -> {
                button.setSelected(true);
                selectedFilter = category;
                loadEntries(category);
            });
            categoryButtons.put(category, button);
            categoryBar.getChildren().add(button);
        }
    }

    private void updateCategoryCounts(Map<Category, Long> counts) {
        long total = counts.values().stream().mapToLong(Long::longValue).sum();
        if (allCategoryButton != null) {
            allCategoryButton.setText("All (" + total + ")");
        }
        for (Map.Entry<Category, ToggleButton> entry : categoryButtons.entrySet()) {
            long count = counts.getOrDefault(entry.getKey(), 0L);
            entry.getValue().setText(entry.getKey().name() + " (" + count + ")");
        }
    }

    private void applySearchFilter(String query) {
        String normalized = query == null ? "" : query.strip().toLowerCase(Locale.ROOT);
        filtered.setPredicate(entry -> normalized.isEmpty()
                || entry.serviceName().toLowerCase(Locale.ROOT).contains(normalized)
                || entry.username().toLowerCase(Locale.ROOT).contains(normalized)
                || entry.category().name().toLowerCase(Locale.ROOT).contains(normalized));
    }

    // --- Detail drawer ---------------------------------------------------------------------

    private void showDetail(DecryptedEntry entry) {
        if (entry == null) {
            detailService.setText("—");
            detailUsername.setText("");
            detailPassword.setText(MASK);
            detailNotes.setText("");
            detailCategory.setText("");
            detailUpdated.setText("");
            revealToggle.setSelected(false);
            revealToggle.setDisable(true);
            updateActionButtons();
            return;
        }
        detailService.setText(entry.serviceName());
        detailUsername.setText(entry.username());
        detailNotes.setText(entry.notes() == null ? "" : new String(entry.notes()));
        detailCategory.setText(entry.category().name());
        detailUpdated.setText(TIME_FORMAT.format(entry.updatedAt()));
        revealToggle.setDisable(false);
        updatePasswordDisplay(entry);
        updateActionButtons();
    }

    private void updatePasswordDisplay(DecryptedEntry entry) {
        if (entry == null) {
            detailPassword.setText(MASK);
        } else {
            detailPassword.setText(revealToggle.isSelected()
                    ? new String(entry.password())
                    : MASK);
        }
    }

    @FXML
    private void onRevealToggle() {
        DecryptedEntry entry = entriesTable.getSelectionModel().getSelectedItem();
        updatePasswordDisplay(entry);
        if (entry != null && revealToggle.isSelected()) {
            long entryId = entry.entryId();
            BackgroundTasks.run(() -> {
                session.recordSecretReveal(entryId);
                return null;
            }, ignored -> { }, error -> {
                if (session.isUnlocked()) {
                    showStatus("Could not record the audit event.");
                }
            });
        }
    }

    // --- CRUD actions ----------------------------------------------------------------------

    @FXML
    private void onCopyUsername() {
        copySelected(false);
    }

    @FXML
    private void onCopyPassword() {
        copySelected(true);
    }

    private void copySelected(boolean password) {
        DecryptedEntry entry = entriesTable.getSelectionModel().getSelectedItem();
        if (entry == null) {
            return;
        }
        if (password && entry.password().length == 0) {
            return;
        }
        if (!password && entry.username().isEmpty()) {
            return;
        }
        clearStatus();
        try {
            if (password) {
                clipboard.copySecret(entry.password());
                startToast("Password");
                long entryId = entry.entryId();
                BackgroundTasks.run(() -> {
                    session.recordSecretCopy(entryId);
                    return null;
                }, ignored -> { }, error -> {
                    if (!detached && session.isUnlocked()) {
                        showStatus("Copied, but the audit log could not record it.");
                    }
                });
            } else {
                clipboard.copyText(entry.username());
                startToast("Username");
            }
        } catch (RuntimeException e) {
            showStatus("Could not copy to the clipboard.");
        }
    }

    @FXML
    private void onAdd() {
        clearStatus();
        Optional<EntryInput> input = showEntryDialog("Add entry", null);
        input.ifPresent(this::submitCreate);
    }

    @FXML
    private void onEdit() {
        DecryptedEntry selected = entriesTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            return;
        }
        clearStatus();
        EntryInput initial = new EntryInput(selected.serviceName(), selected.username(),
                selected.password().clone(),
                selected.notes() == null ? null : selected.notes().clone(), selected.category());
        try {
            Optional<EntryInput> input = showEntryDialog("Edit entry", initial);
            if (input.isPresent()) {
                submitUpdate(selected.entryId(), input.get());
            }
        } finally {
            wipe(initial.password());
            wipe(initial.notes());
        }
    }

    @FXML
    private void onDelete() {
        DecryptedEntry selected = entriesTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            return;
        }
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION,
                "Delete \"" + selected.serviceName() + "\"?",
                ButtonType.OK, ButtonType.CANCEL);
        confirm.setTitle("Delete entry");
        confirm.setHeaderText(null);
        if (rootWindowAvailable()) {
            confirm.initOwner(rootSceneWindow());
        }
        registerDialog(confirm, () -> { });
        try {
            if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                return;
            }
        } finally {
            unregisterDialog(confirm);
        }
        long entryId = selected.entryId();
        clearStatus();
        setBusy(true);
        BackgroundTasks.run(() -> {
            session.deleteEntry(entryId);
            return null;
        }, ignored -> {
            setBusy(false);
            loadEntries(selectedFilter);
        }, error -> {
            setBusy(false);
            showStatus("Could not delete the entry.");
        });
    }

    private void submitCreate(EntryInput input) {
        if (input.serviceName().isEmpty()) {
            wipeInput(input);
            showStatus("Service name is required.");
            return;
        }
        setBusy(true);
        BackgroundTasks.run(() -> {
            try {
                session.createEntry(input.serviceName(), input.username(), input.password(),
                        input.notes(), input.category());
                return null;
            } finally {
                wipeInput(input);
            }
        }, ignored -> {
            setBusy(false);
            loadEntries(selectedFilter);
        }, error -> {
            setBusy(false);
            showStatus("Could not save the entry.");
        });
    }

    private void submitUpdate(long entryId, EntryInput input) {
        if (input.serviceName().isEmpty()) {
            wipeInput(input);
            showStatus("Service name is required.");
            return;
        }
        setBusy(true);
        BackgroundTasks.run(() -> {
            try {
                session.updateEntry(entryId, input.serviceName(), input.username(),
                        input.password(), input.notes(), input.category());
                return null;
            } finally {
                wipeInput(input);
            }
        }, ignored -> {
            setBusy(false);
            loadEntries(selectedFilter);
        }, error -> {
            setBusy(false);
            showStatus("Could not save the entry.");
        });
    }

    // --- Dialogs ---------------------------------------------------------------------------

    private Optional<EntryInput> showEntryDialog(String title, EntryInput initial) {
        Dialog<EntryInput> dialog = new Dialog<>();
        if (rootWindowAvailable()) {
            dialog.initOwner(rootSceneWindow());
        }
        dialog.setTitle(title);
        dialog.setHeaderText(null);
        ButtonType save = new ButtonType("Save", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(save, ButtonType.CANCEL);

        TextField service = new TextField(initial == null ? "" : initial.serviceName());
        service.setPromptText("Service name");
        Button saveButton = (Button) dialog.getDialogPane().lookupButton(save);
        saveButton.disableProperty().bind(Bindings.createBooleanBinding(
                () -> service.getText() == null || service.getText().trim().isEmpty(),
                service.textProperty()));
        TextField username = new TextField(initial == null ? "" : initial.username());
        username.setPromptText("Username");
        PasswordField password = new PasswordField();
        password.setPromptText("Password");
        if (initial != null) {
            password.setText(new String(initial.password()));
        }
        Button generate = new Button("Generate");
        generate.setOnAction(event -> openGeneratorDialog(password));
        HBox passwordRow = new HBox(8, password, generate);
        HBox.setHgrow(password, Priority.ALWAYS);
        TextArea notes = new TextArea(initial == null || initial.notes() == null
                ? "" : new String(initial.notes()));
        notes.setPromptText("Notes");
        notes.setPrefRowCount(3);
        ComboBox<Category> category =
                new ComboBox<>(FXCollections.observableArrayList(Category.values()));
        category.setValue(initial == null ? Category.LOGIN : initial.category());

        GridPane grid = new GridPane();
        grid.setHgap(8);
        grid.setVgap(8);
        grid.setPadding(new Insets(16));
        grid.add(new Label("Service"), 0, 0);
        grid.add(service, 1, 0);
        grid.add(new Label("Username"), 0, 1);
        grid.add(username, 1, 1);
        grid.add(new Label("Password"), 0, 2);
        grid.add(passwordRow, 1, 2);
        grid.add(new Label("Notes"), 0, 3);
        grid.add(notes, 1, 3);
        grid.add(new Label("Category"), 0, 4);
        grid.add(category, 1, 4);
        dialog.getDialogPane().setContent(grid);

        dialog.setResultConverter(button -> {
            if (button != save) {
                return null;
            }
            char[] passwordChars = password.getText() == null
                    ? new char[0] : password.getText().toCharArray();
            String notesText = notes.getText();
            char[] notesChars = notesText == null || notesText.isEmpty()
                    ? null : notesText.toCharArray();
            return new EntryInput(
                    service.getText() == null ? "" : service.getText().trim(),
                    username.getText() == null ? "" : username.getText().trim(),
                    passwordChars,
                    notesChars,
                    category.getValue() == null ? Category.LOGIN : category.getValue());
        });
        Runnable cleanup = () -> {
            service.clear();
            username.clear();
            password.clear();
            notes.clear();
        };
        registerDialog(dialog, cleanup);
        try {
            return dialog.showAndWait();
        } finally {
            cleanup.run();
            unregisterDialog(dialog);
        }
    }

    private void openGeneratorDialog(PasswordField passwordField) {
        Dialog<char[]> generatorDialog = PasswordGeneratorDialog.create(passwordGenerator);
        if (rootWindowAvailable()) {
            generatorDialog.initOwner(rootSceneWindow());
        }
        registerDialog(generatorDialog, () -> { });
        try {
            generatorDialog.showAndWait().ifPresent(chars -> {
                try {
                    passwordField.setText(new String(chars));
                } finally {
                    wipe(chars);
                }
            });
        } finally {
            unregisterDialog(generatorDialog);
        }
    }

    private void onVaultLocked() {
        clearSensitiveState();
        detach();
    }

    private void detach() {
        if (detached) {
            return;
        }
        detached = true;
        session.removeLockListener(lockListener);
        navigator.currentRouteProperty().removeListener(routeListener);
        clipboard.close();
    }

    // --- Helpers ---------------------------------------------------------------------------

    private void clearSensitiveState() {
        closeActiveDialogs();
        entriesTable.getSelectionModel().clearSelection();
        allEntries.clear();
        showDetail(null);
        revealToggle.setSelected(false);
        detailPassword.setText(MASK);
        detailNotes.setText("");
        statusLabel.setText("");
        stopToast();
        toastLabel.setText("");
        searchField.clear();
    }

    private void registerDialog(Dialog<?> dialog, Runnable cleanup) {
        openDialogs.add(new OpenDialog(dialog, cleanup));
    }

    private void unregisterDialog(Dialog<?> dialog) {
        openDialogs.removeIf(open -> open.dialog() == dialog);
    }

    private void closeActiveDialogs() {
        List<OpenDialog> open = new ArrayList<>(openDialogs);
        openDialogs.clear();
        for (OpenDialog entry : open) {
            try {
                entry.cleanup().run();
            } catch (RuntimeException ignored) {
                // keep closing the other dialogs
            }
        }
        for (OpenDialog entry : open) {
            entry.dialog().setResult(null);
            entry.dialog().close();
        }
    }

    private void setBusy(boolean busy) {
        this.busy = busy;
        progress.setVisible(busy);
        progress.setManaged(busy);
        searchField.setDisable(busy);
        categoryBar.setDisable(busy);
        entriesTable.setDisable(busy);
        addButton.setDisable(busy);
        updateActionButtons();
    }

    private void updateActionButtons() {
        DecryptedEntry selected = entriesTable.getSelectionModel().getSelectedItem();
        boolean hasSelection = selected != null;
        editButton.setDisable(busy || !hasSelection);
        deleteButton.setDisable(busy || !hasSelection);
        copyUsernameButton.setDisable(busy || !hasSelection || selected.username().isEmpty());
        copyPasswordButton.setDisable(busy || !hasSelection || selected.password().length == 0);
    }

    private void startToast(String what) {
        stopToast();
        toastWhat = what;
        updateToast();
        toastTimeline = new Timeline(new KeyFrame(Duration.seconds(1), event -> updateToast()));
        toastTimeline.setCycleCount(Timeline.INDEFINITE);
        toastTimeline.play();
    }

    private void updateToast() {
        java.time.Duration left = clipboard.remaining();
        if (left.isZero()) {
            toastLabel.setText("");
            stopToast();
            return;
        }
        long seconds = (left.toMillis() + 999) / 1000;
        toastLabel.setText(toastWhat + " copied — clipboard clears in " + seconds + " s");
    }

    private void stopToast() {
        if (toastTimeline != null) {
            toastTimeline.stop();
            toastTimeline = null;
        }
        toastWhat = null;
    }

    private boolean rootWindowAvailable() {
        return detailPane.getScene() != null && detailPane.getScene().getWindow() != null;
    }

    private javafx.stage.Window rootSceneWindow() {
        return detailPane.getScene().getWindow();
    }

    private void showStatus(String message) {
        statusLabel.setText(message);
    }

    private void clearStatus() {
        statusLabel.setText("");
    }

    private static void wipeInput(EntryInput input) {
        wipe(input.password());
        wipe(input.notes());
    }

    private static void wipe(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }

    private record LoadResult(int token, List<DecryptedEntry> entries,
            Map<Category, Long> counts) {
    }

    private record OpenDialog(Dialog<?> dialog, Runnable cleanup) {
    }

    private record EntryInput(String serviceName, String username, char[] password, char[] notes,
            Category category) {
    }
}
