package com.morgana.ui.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.VaultSessionManager;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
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
        Platform.startup(() -> { });
    }

    @Test
    void lockingTheVaultReturnsToUnlockAndHidesTheMenu(@TempDir Path temp) throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(temp.resolve("test.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(
                    database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
            session.createVault("user", "correct horse battery".toCharArray());

            FXMLLoader loader = new FXMLLoader(Route.class.getResource("shell.fxml"));
            loader.setControllerFactory(type -> new ShellController(session));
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

    private static <T> T onFxThread(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }
}
