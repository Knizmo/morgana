package com.morgana.ui.vault;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.AuditLogDao;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.ClipboardAccess;
import com.morgana.service.session.ClipboardService;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.FxToolkit;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.awt.GraphicsEnvironment;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.Collection;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.function.BooleanSupplier;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.stage.Window;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class VaultControllerTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final String MASK = "••••••••";

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @BeforeAll
    static void startJavaFx() {
        FxToolkit.start();
        // A dialog in this test can be the only window; keep the FX toolkit alive when it closes.
        Platform.setImplicitExit(false);
    }

    @Test
    void viewLoadsFiltersRevealsAuditsAndClearsOnLock(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("vault-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            DecryptedEntry bank = session.createEntry("Bank of Example", "alice",
                    "s3cret-pw".toCharArray(), "my note".toCharArray(), Category.LOGIN);
            session.createEntry("Cloud API", "bob", "api-key".toCharArray(), null,
                    Category.API_KEY);
            session.createEntry("Visa", "alice", "card-pin".toCharArray(), null, Category.CARD);
            long ownerId = session.vaultUser().orElseThrow().userId();
            AuditLogDao auditDao = new AuditLogDao(database.dataSource());

            Screen screen = loadScreen(session);

            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 3),
                    Duration.ofSeconds(15));
            assertEquals("All (3)", onFxThread(screen.allButton::getText));
            assertEquals("LOGIN (1)", onFxThread(() -> buttonText(screen, Category.LOGIN)));
            assertEquals("CARD (1)", onFxThread(() -> buttonText(screen, Category.CARD)));
            assertEquals("NOTE (0)", onFxThread(() -> buttonText(screen, Category.NOTE)));
            assertEquals("API_KEY (1)", onFxThread(() -> buttonText(screen, Category.API_KEY)));
            assertFalse(onFxThread(() -> categoryButton(screen, Category.API_KEY)
                    .isMnemonicParsing()), "API_KEY must render its underscore, not treat it as a mnemonic");

            // Live search narrows the loaded entries.
            onFxThread(() -> {
                screen.searchField.setText("bank");
                return null;
            });
            assertEquals(1, onFxThread(() -> screen.table.getItems().size()));
            assertEquals("Bank of Example",
                    onFxThread(() -> screen.table.getItems().get(0).serviceName()));

            onFxThread(() -> {
                screen.searchField.setText("");
                return null;
            });
            assertEquals(3, onFxThread(() -> screen.table.getItems().size()));

            // Select the bank entry: password is masked by default, reveal toggles it and audits.
            onFxThread(() -> {
                selectByName(screen, "Bank of Example");
                return null;
            });
            assertEquals("Bank of Example", onFxThread(screen.detailService::getText));
            assertEquals("alice", onFxThread(screen.detailUsername::getText));
            assertEquals(MASK, onFxThread(screen.detailPassword::getText));
            assertFalse(onFxThread(screen.revealToggle::isSelected));

            onFxThread(() -> {
                screen.revealToggle.fire();
                return null;
            });
            assertTrue(onFxThread(screen.revealToggle::isSelected));
            assertEquals("s3cret-pw", onFxThread(screen.detailPassword::getText));
            waitUntil(() -> hasAuditEvent(auditDao, ownerId, AuditEventType.REVEAL_PASSWORD,
                    bank.entryId()), Duration.ofSeconds(10));

            // Selecting another entry hides the previous password again.
            onFxThread(() -> {
                selectByName(screen, "Visa");
                return null;
            });
            assertFalse(onFxThread(screen.revealToggle::isSelected));
            assertEquals(MASK, onFxThread(screen.detailPassword::getText));
            assertEquals("Visa", onFxThread(screen.detailService::getText));

            // Category filter uses the session/DAO query and reloads the table.
            onFxThread(() -> {
                categoryButton(screen, Category.CARD).fire();
                return null;
            });
            waitUntil(() -> onFxBool(() -> {
                var items = screen.table.getItems();
                return items.size() == 1 && items.get(0).serviceName().equals("Visa");
            }), Duration.ofSeconds(15));

            // Locking clears the table and the detail drawer.
            session.lock();
            waitUntil(() -> onFxBool(() -> screen.table.getItems().isEmpty()),
                    Duration.ofSeconds(10));
            assertEquals("—", onFxThread(screen.detailService::getText));
            assertEquals(MASK, onFxThread(screen.detailPassword::getText));
            assertTrue(onFxThread(screen.editButton::isDisable));
            session.close();
        }
    }

    @Test
    void lockingWithTheEditDialogOpenClosesItAndClearsItsFields(@TempDir Path temp)
            throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("dialog-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank of Example", "alice", "s3cret-pw".toCharArray(),
                    "my note".toCharArray(), Category.LOGIN);

            Screen screen = loadScreen(session);
            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 1),
                    Duration.ofSeconds(15));
            onFxThread(() -> {
                selectByName(screen, "Bank of Example");
                return null;
            });
            assertEquals("Bank of Example", onFxThread(screen.detailService::getText));

            // Open the modal Edit dialog without blocking the test thread.
            Platform.runLater(screen.editButton::fire);
            DialogPane dialogPane = waitForDialogPane(Duration.ofSeconds(10));
            Node[] fields = onFxThread(() -> findDialogFields(dialogPane));
            TextField serviceField = (TextField) fields[0];
            TextField usernameField = (TextField) fields[1];
            PasswordField passwordField = (PasswordField) fields[2];
            TextArea notesArea = (TextArea) fields[3];
            Button saveButton = onFxThread(() -> (Button) dialogPane.lookupAll(".button").stream()
                    .filter(node -> node instanceof Button button && "Save".equals(button.getText()))
                    .findFirst().orElseThrow());

            assertEquals("Bank of Example", onFxThread(serviceField::getText));
            assertEquals("alice", onFxThread(usernameField::getText));
            assertEquals("s3cret-pw", onFxThread(passwordField::getText));
            assertEquals("my note", onFxThread(notesArea::getText));
            assertFalse(onFxThread(saveButton::isDisable), "Save is enabled with a service name");
            onFxThread(() -> {
                serviceField.clear();
                return null;
            });
            assertTrue(onFxThread(saveButton::isDisable),
                    "Save must stay disabled while the service name is empty");
            onFxThread(() -> {
                serviceField.setText("Bank of Example");
                return null;
            });
            assertFalse(onFxThread(saveButton::isDisable));

            session.lock();

            waitUntil(() -> onFxBool(() -> serviceField.getText().isEmpty()
                    && usernameField.getText().isEmpty()
                    && passwordField.getText().isEmpty()
                    && notesArea.getText().isEmpty()), Duration.ofSeconds(10));
            waitUntil(() -> onFxBool(() -> Window.getWindows().stream()
                    .filter(Window::isShowing)
                    .map(Window::getScene)
                    .filter(Objects::nonNull)
                    .noneMatch(scene -> scene.getRoot() == dialogPane)), Duration.ofSeconds(10));
            assertTrue(onFxBool(() -> screen.table.getItems().isEmpty()));
            assertFalse(session.isUnlocked());
            session.close();
        }
    }

    @Test
    void copyActionsSetTheClipboardShowACountdownAndClearOnLock(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("copy-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            DecryptedEntry entry = session.createEntry("Bank of Example", "alice",
                    "s3cret-pw".toCharArray(), null, Category.LOGIN);
            long ownerId = session.vaultUser().orElseThrow().userId();
            AuditLogDao auditDao = new AuditLogDao(database.dataSource());
            FakeClipboard fakeClipboard = new FakeClipboard();
            ClipboardService clipboard = new ClipboardService(session, fakeClipboard,
                    Clock.systemUTC(), Duration.ofSeconds(20));
            Screen screen = loadScreen(session, clipboard);

            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 1),
                    Duration.ofSeconds(15));
            onFxThread(() -> {
                selectByName(screen, "Bank of Example");
                return null;
            });
            assertFalse(onFxThread(screen.copyPasswordButton::isDisable));

            onFxThread(() -> {
                screen.copyPasswordButton.fire();
                return null;
            });
            assertEquals("s3cret-pw", fakeClipboard.text);
            assertTrue(onFxThread(screen.toastLabel::getText).contains("Password copied"));
            assertTrue(onFxThread(screen.toastLabel::getText).contains("20 s"));
            waitUntil(() -> hasAuditEvent(auditDao, ownerId, AuditEventType.COPY_PASSWORD,
                    entry.entryId()), Duration.ofSeconds(10));

            onFxThread(() -> {
                screen.copyUsernameButton.fire();
                return null;
            });
            assertEquals("alice", fakeClipboard.text);
            assertTrue(onFxThread(screen.toastLabel::getText).contains("Username copied"));

            session.lock();
            waitUntil(() -> onFxBool(() -> fakeClipboard.text == null
                    && screen.table.getItems().isEmpty()
                    && screen.toastLabel.getText().isEmpty()), Duration.ofSeconds(10));
            assertFalse(session.isUnlocked());
            clipboard.close();
            session.close();
        }
    }

    @Test
    void copyButtonsAreDisabledWhenThereIsNothingToCopy(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("empty-copy-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Note only", "", new char[0], "body".toCharArray(),
                    Category.NOTE);
            Screen screen = loadScreen(session);

            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 1),
                    Duration.ofSeconds(15));
            onFxThread(() -> {
                selectByName(screen, "Note only");
                return null;
            });

            assertTrue(onFxThread(screen.copyUsernameButton::isDisable),
                    "no username to copy");
            assertTrue(onFxThread(screen.copyPasswordButton::isDisable),
                    "no password to copy");
            assertFalse(onFxThread(screen.editButton::isDisable));
            session.close();
        }
    }

    @Test
    void failedCopyAuditShowsAStatusMessage(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("copy-audit-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank of Example", "alice", "s3cret-pw".toCharArray(), null,
                    Category.LOGIN);
            try (java.sql.Connection connection = database.dataSource().getConnection();
                    java.sql.Statement statement = connection.createStatement()) {
                statement.execute("""
                        CREATE TRIGGER fail_copy_audit BEFORE INSERT ON audit_logs
                        WHEN NEW.event_type = 'COPY_PASSWORD'
                        BEGIN SELECT RAISE(ABORT, 'forced failure'); END
                        """);
            }
            FakeClipboard fakeClipboard = new FakeClipboard();
            ClipboardService clipboard = new ClipboardService(session, fakeClipboard,
                    Clock.systemUTC(), Duration.ofSeconds(20));
            Screen screen = loadScreen(session, clipboard);
            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 1),
                    Duration.ofSeconds(15));
            onFxThread(() -> {
                selectByName(screen, "Bank of Example");
                return null;
            });

            onFxThread(() -> {
                screen.copyPasswordButton.fire();
                return null;
            });

            assertEquals("s3cret-pw", fakeClipboard.text,
                    "the copy must still work when audit logging fails");
            waitUntil(() -> onFxBool(() -> screen.statusLabel.getText()
                    .contains("audit log could not record it")), Duration.ofSeconds(10));
            clipboard.close();
            session.close();
        }
    }

    @Test
    void leavingTheScreenRemovesTheLockListener(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("detach-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank of Example", "alice", "pw".toCharArray(), null,
                    Category.LOGIN);

            assertEquals(0, lockListenerCount(session));
            Screen screen = loadScreen(session);
            assertEquals(1, lockListenerCount(session));

            onFxThread(() -> {
                screen.navigator.show(Route.UNLOCK);
                return null;
            });

            assertEquals(0, lockListenerCount(session),
                    "leaving the Vault screen must detach its lock listener");
            session.close();
        }
    }

    private static boolean hasAuditEvent(AuditLogDao auditDao, long ownerId, AuditEventType type,
            long entryId) {
        try {
            return auditDao.findByUserId(ownerId).stream().anyMatch(event ->
                    event.eventType() == type && Long.valueOf(entryId).equals(event.entryId()));
        } catch (SQLException e) {
            return false;
        }
    }

    private static int lockListenerCount(VaultSessionManager session) throws Exception {
        Field field = VaultSessionManager.class.getDeclaredField("lockListeners");
        field.setAccessible(true);
        return ((Collection<?>) field.get(session)).size();
    }

    private static DialogPane waitForDialogPane(Duration timeout) throws Exception {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            DialogPane pane = onFxThread(() -> Window.getWindows().stream()
                    .filter(Window::isShowing)
                    .map(Window::getScene)
                    .filter(Objects::nonNull)
                    .map(Scene::getRoot)
                    .filter(root -> root instanceof DialogPane)
                    .map(root -> (DialogPane) root)
                    .findFirst().orElse(null));
            if (pane != null) {
                return pane;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Dialog never appeared");
    }

    private static Node[] findDialogFields(DialogPane dialogPane) {
        GridPane grid = (GridPane) dialogPane.getContent();
        TextField service = null;
        TextField username = null;
        PasswordField password = null;
        TextArea notes = null;
        for (Node node : grid.getChildren()) {
            Integer row = GridPane.getRowIndex(node);
            int rowIndex = row == null ? 0 : row;
            if (node instanceof PasswordField field) {
                password = field;
            } else if (node instanceof HBox hbox) {
                for (Node child : hbox.getChildren()) {
                    if (child instanceof PasswordField field) {
                        password = field;
                    }
                }
            } else if (node instanceof TextField field) {
                if (rowIndex == 0) {
                    service = field;
                } else if (rowIndex == 1) {
                    username = field;
                }
            } else if (node instanceof TextArea area) {
                notes = area;
            }
        }
        if (service == null || username == null || password == null || notes == null) {
            throw new AssertionError("Edit dialog fields not found");
        }
        return new Node[] {service, username, password, notes};
    }

    private static String buttonText(Screen screen, Category category) {
        return categoryButton(screen, category).getText();
    }

    private static ToggleButton categoryButton(Screen screen, Category category) {
        return (ToggleButton) screen.categoryBar.getChildren().stream()
                .filter(node -> node instanceof ToggleButton)
                .map(node -> (ToggleButton) node)
                .filter(button -> button.getText().startsWith(category.name() + " "))
                .findFirst().orElseThrow();
    }

    private static void selectByName(Screen screen, String serviceName) {
        for (DecryptedEntry entry : screen.table.getItems()) {
            if (entry.serviceName().equals(serviceName)) {
                screen.table.getSelectionModel().select(entry);
                return;
            }
        }
        throw new AssertionError("No entry named " + serviceName);
    }

    private static Screen loadScreen(VaultSessionManager session) throws Exception {
        return loadScreen(session, null);
    }

    private static Screen loadScreen(VaultSessionManager session, ClipboardService clipboard)
            throws Exception {
        return onFxThread(() -> {
            FXMLLoader loader = new FXMLLoader(VaultController.class.getResource("vault.fxml"));
            Navigator navigator = new Navigator(new StackPane(), session);
            loader.setControllerFactory(type -> clipboard == null
                    ? new VaultController(session, navigator)
                    : new VaultController(session, navigator, clipboard));
            loader.load();
            return new Screen(loader.getNamespace(), navigator);
        });
    }

    /** In-memory clipboard for tests; clearIfEquals only clears our own value. */
    private static final class FakeClipboard implements ClipboardAccess {

        private String text;

        @Override
        public void setText(String value) {
            text = value;
        }

        @Override
        public void clearIfEquals(String expected) {
            if (expected != null && expected.equals(text)) {
                text = null;
            }
        }
    }

    private static void waitUntil(BooleanSupplier condition, Duration timeout) throws Exception {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(25);
        }
        throw new AssertionError("Condition not met within " + timeout);
    }

    private static boolean onFxBool(Callable<Boolean> action) {
        try {
            return Boolean.TRUE.equals(onFxThread(action));
        } catch (Exception e) {
            return false;
        }
    }

    /** Widgets obtained from the FXML namespace. */
    private static final class Screen {

        private final Navigator navigator;
        private final TextField searchField;
        private final HBox categoryBar;
        private final ToggleButton allButton;
        private final TableView<DecryptedEntry> table;
        private final Label detailService;
        private final Label detailUsername;
        private final Label detailPassword;
        private final CheckBox revealToggle;
        private final Button editButton;
        private final Button copyUsernameButton;
        private final Button copyPasswordButton;
        private final Label toastLabel;
        private final Label statusLabel;

        @SuppressWarnings("unchecked")
        private Screen(java.util.Map<String, Object> ns, Navigator navigator) {
            this.navigator = navigator;
            searchField = (TextField) ns.get("searchField");
            categoryBar = (HBox) ns.get("categoryBar");
            allButton = (ToggleButton) categoryBar.getChildren().get(0);
            table = (TableView<DecryptedEntry>) ns.get("entriesTable");
            detailService = (Label) ns.get("detailService");
            detailUsername = (Label) ns.get("detailUsername");
            detailPassword = (Label) ns.get("detailPassword");
            revealToggle = (CheckBox) ns.get("revealToggle");
            editButton = (Button) ns.get("editButton");
            copyUsernameButton = (Button) ns.get("copyUsernameButton");
            copyPasswordButton = (Button) ns.get("copyPasswordButton");
            toastLabel = (Label) ns.get("toastLabel");
            statusLabel = (Label) ns.get("statusLabel");
            Object ignored = ns.get("serviceColumn");
            assertTrue(ignored instanceof TableColumn);
        }
    }
}
