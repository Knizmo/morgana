package com.morgana.ui.importer;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.FxToolkit;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.awt.GraphicsEnvironment;
import java.nio.file.Files;
import java.nio.file.Path;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableView;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class ImportControllerTest {

    @TempDir Path temp;
    private DatabaseConfig database;
    private VaultSessionManager session;
    private ImportController controller;
    private Parent screen;

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @BeforeEach
    void openScreen() throws Exception {
        FxToolkit.start();
        database = DatabaseConfig.forFile(temp.resolve("test.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(
                database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
        session.createVault("user", "correct horse battery".toCharArray());
        AuditService audit = new AuditService(database.dataSource());

        onFxThread(() -> {
            Navigator navigator = new Navigator(new StackPane(), session, audit);
            navigator.show(Route.IMPORT); // also proves the navigator can build this screen
            FXMLLoader loader = new FXMLLoader(Route.class.getResource(Route.IMPORT.fxmlPath()));
            loader.setControllerFactory(type -> new ImportController(session, navigator, audit));
            screen = loader.load();
            controller = loader.getController();
            return null;
        });
    }

    @AfterEach
    void closeVault() {
        session.close();
        database.close();
    }

    @Test
    void previewsThenImports() throws Exception {
        Path file = sample("chrome.csv");
        open(file);
        waitUntilVisible("#previewPane");
        assertEquals(3, rows());
        assertEquals("Import 3 entries", text("#importButton"));
        assertTrue(text("#problemsLabel").contains("Line 5, damaged row"));
        assertEquals(0, session.getEntries().size()); // nothing is saved before the user agrees

        onFxThread(() -> {
            ((Button) screen.lookup("#importButton")).fire();
            return null;
        });
        waitUntilVisible("#donePane");
        assertEquals(3, session.getEntries().size());
        assertTrue(text("#deleteLabel").contains(file.toString()));
    }

    @Test
    void explainsWhyAFileIsRefused() throws Exception {
        open(Files.writeString(temp.resolve("notes.csv"), "hello"));
        waitUntilVisible("#errorLabel");
        assertTrue(text("#errorLabel").startsWith("This is not an export"));
    }

    @Test
    void lockingClearsThePreview() throws Exception {
        open(sample("chrome.csv"));
        waitUntilVisible("#previewPane");

        session.lock();

        assertEquals(0, onFxThread(this::rows)); // queued after the screen's own lock handler
    }

    private void open(Path file) throws Exception {
        onFxThread(() -> {
            controller.open(file);
            return null;
        });
    }

    private int rows() {
        return ((TableView<?>) screen.lookup("#table")).getItems().size();
    }

    private String text(String id) throws Exception {
        return onFxThread(() -> screen.lookup(id) instanceof Button button
                ? button.getText() : ((Label) screen.lookup(id)).getText());
    }

    private void waitUntilVisible(String id) throws Exception {
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (!onFxThread(() -> screen.lookup(id).isVisible())) {
            assertTrue(System.nanoTime() < deadline, id + " never appeared");
            Thread.sleep(20);
        }
    }

    private static Path sample(String name) throws Exception {
        return Path.of(ImportControllerTest.class.getResource("/import/" + name).toURI());
    }
}
