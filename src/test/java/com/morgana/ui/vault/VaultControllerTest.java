package com.morgana.ui.vault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.Navigator;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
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
        try {
            Platform.startup(() -> { });
        } catch (IllegalStateException alreadyRunning) {
            // ShellTest (same package tree, earlier alphabetically) already started the toolkit.
        }
    }

    @Test
    void viewLoadsFiltersRevealsAndClearsOnLock(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("vault-ui.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            session.createEntry("Bank of Example", "alice", "s3cret-pw".toCharArray(),
                    "my note".toCharArray(), Category.LOGIN);
            session.createEntry("Cloud API", "bob", "api-key".toCharArray(), null,
                    Category.API_KEY);
            session.createEntry("Visa", "alice", "card-pin".toCharArray(), null, Category.CARD);

            Screen screen = loadScreen(session);

            waitUntil(() -> onFxBool(() -> screen.table.getItems().size() == 3),
                    Duration.ofSeconds(15));
            assertEquals("All (3)", onFx(screen.allButton::getText));
            assertEquals("LOGIN (1)", onFx(() -> buttonText(screen, Category.LOGIN)));
            assertEquals("CARD (1)", onFx(() -> buttonText(screen, Category.CARD)));
            assertEquals("NOTE (0)", onFx(() -> buttonText(screen, Category.NOTE)));

            // Live search narrows the loaded entries.
            onFx(() -> {
                screen.searchField.setText("bank");
                return null;
            });
            assertEquals(1, onFx(() -> screen.table.getItems().size()));
            assertEquals("Bank of Example",
                    onFx(() -> screen.table.getItems().get(0).serviceName()));

            onFx(() -> {
                screen.searchField.setText("");
                return null;
            });
            assertEquals(3, onFx(() -> screen.table.getItems().size()));

            // Select the bank entry: password is masked by default, reveal toggles it.
            onFx(() -> {
                selectByName(screen, "Bank of Example");
                return null;
            });
            assertEquals("Bank of Example", onFx(screen.detailService::getText));
            assertEquals("alice", onFx(screen.detailUsername::getText));
            assertEquals(MASK, onFx(screen.detailPassword::getText));
            assertFalse(onFx(screen.revealToggle::isSelected));

            onFx(() -> {
                screen.revealToggle.fire();
                return null;
            });
            assertTrue(onFx(screen.revealToggle::isSelected));
            assertEquals("s3cret-pw", onFx(screen.detailPassword::getText));

            // Selecting another entry hides the previous password again.
            onFx(() -> {
                selectByName(screen, "Visa");
                return null;
            });
            assertFalse(onFx(screen.revealToggle::isSelected));
            assertEquals(MASK, onFx(screen.detailPassword::getText));
            assertEquals("Visa", onFx(screen.detailService::getText));

            // Category filter uses the session/DAO query and reloads the table.
            onFx(() -> {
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
            assertEquals("—", onFx(screen.detailService::getText));
            assertEquals(MASK, onFx(screen.detailPassword::getText));
            assertTrue(onFx(screen.editButton::isDisable));
            session.close();
        }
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
        return onFx(() -> {
            FXMLLoader loader = new FXMLLoader(VaultController.class.getResource("vault.fxml"));
            Navigator navigator = new Navigator(new StackPane(), session);
            loader.setControllerFactory(type -> new VaultController(session, navigator));
            loader.load();
            return new Screen(loader);
        });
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
            return Boolean.TRUE.equals(onFx(action));
        } catch (Exception e) {
            return false;
        }
    }

    private static <T> T onFx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }

    /** Widgets obtained from the FXML namespace. */
    private static final class Screen {

        private final TextField searchField;
        private final HBox categoryBar;
        private final ToggleButton allButton;
        private final TableView<DecryptedEntry> table;
        private final Label detailService;
        private final Label detailUsername;
        private final Label detailPassword;
        private final CheckBox revealToggle;
        private final javafx.scene.control.Button editButton;

        @SuppressWarnings("unchecked")
        private Screen(FXMLLoader loader) {
            var ns = loader.getNamespace();
            searchField = (TextField) ns.get("searchField");
            categoryBar = (HBox) ns.get("categoryBar");
            allButton = (ToggleButton) categoryBar.getChildren().get(0);
            table = (TableView<DecryptedEntry>) ns.get("entriesTable");
            detailService = (Label) ns.get("detailService");
            detailUsername = (Label) ns.get("detailUsername");
            detailPassword = (Label) ns.get("detailPassword");
            revealToggle = (CheckBox) ns.get("revealToggle");
            editButton = (javafx.scene.control.Button) ns.get("editButton");
            // Force the table columns to be created by FXML (referenced so unused warnings stay quiet)
            Object ignored = ns.get("serviceColumn");
            assertTrue(ignored instanceof TableColumn);
        }
    }
}
