package com.morgana.ui.common;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.Pane;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class ShellTest {

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @BeforeAll
    static void startJavaFx() {
        FxToolkit.start();
    }

    @Test
    void lockingTheVaultReturnsToUnlockAndHidesTheMenu(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("test.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(
                    database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
            session.createVault("user", "correct horse battery".toCharArray());

            FXMLLoader loader = new FXMLLoader(Route.class.getResource("shell.fxml"));
            loader.setControllerFactory(type -> new ShellController(
                    session, new AuditService(database.dataSource())));
            Parent shell = onFxThread(loader::load);
            ShellController controller = loader.getController();
            Navigator navigator = controller.navigator();

            onFxThread(() -> {
                navigator.show(Route.VAULT);
                return null;
            });
            assertTrue(onFxThread(() -> shell.lookup("#menu").isVisible()));

            session.lock(); // from another thread, exactly like auto-lock

            assertEquals(Route.UNLOCK, onFxThread(() -> navigator.currentRouteProperty().get()));
            assertFalse(onFxThread(() -> shell.lookup("#menu").isVisible()));
        }
    }

    @Test
    void clickingTheCurrentMenuItemKeepsTheScreen(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("test.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(
                    database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
            session.createVault("user", "correct horse battery".toCharArray());

            FXMLLoader loader = new FXMLLoader(Route.class.getResource("shell.fxml"));
            loader.setControllerFactory(type -> new ShellController(
                    session, new AuditService(database.dataSource())));
            onFxThread(loader::load);
            Pane content = (Pane) loader.getNamespace().get("content");
            Pane menuItems = (Pane) loader.getNamespace().get("menuItems");

            onFxThread(() -> {
                ToggleButton settings = menuItems.getChildren().stream()
                        .map(ToggleButton.class::cast)
                        .filter(button -> button.getText().equals(Route.SETTINGS.title()))
                        .findFirst().orElseThrow();
                settings.fire();
                Node screen = content.getChildren().get(0);

                settings.fire();

                // A second copy would leave the first one alive, with its typed passwords.
                assertSame(screen, content.getChildren().get(0));
                assertTrue(settings.isSelected());
                return null;
            });
            session.close();
        }
    }

    @Test
    void backgroundWorkReportsBackOnTheFxThread() throws Exception {
        CompletableFuture<Boolean> workOnFx = new CompletableFuture<>();
        CompletableFuture<Boolean> callbackOnFx = new CompletableFuture<>();

        onFxThread(() -> {
            BackgroundTasks.run(
                    () -> workOnFx.complete(Platform.isFxApplicationThread()),
                    result -> callbackOnFx.complete(Platform.isFxApplicationThread()),
                    callbackOnFx::completeExceptionally);
            return null;
        });

        assertFalse(workOnFx.get(10, TimeUnit.SECONDS), "slow work must not block the window");
        assertTrue(callbackOnFx.get(10, TimeUnit.SECONDS), "only the FX thread may update the UI");
    }
}
