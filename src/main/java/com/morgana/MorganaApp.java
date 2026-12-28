package com.morgana;

import atlantafx.base.theme.PrimerDark;
import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.audit.AuditService;
import com.morgana.service.session.AutoLockService;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.CrashHandler;
import com.morgana.ui.common.Route;
import com.morgana.ui.common.ShellController;
import java.io.IOException;
import java.sql.SQLException;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.input.InputEvent;
import javafx.stage.Stage;

/** JavaFX entry point: applies the theme and opens the main window. */
public class MorganaApp extends Application {

    private DatabaseConfig database;
    private AutoLockService autoLock;

    @Override
    public void start(Stage stage) {
        try {
            open(stage);
        } catch (Exception e) {
            CrashHandler.printLocation(e);
            CrashHandler.showError("Morgana could not start.");
            Platform.exit();
        }
    }

    private void open(Stage stage) throws IOException, SQLException {
        database = DatabaseConfig.forFile(AppFolder.prepare().resolve("morgana.db"));
        new MigrationRunner(database.dataSource()).migrate();
        VaultSessionManager session = new VaultSessionManager(database.dataSource());
        AuditService audit = new AuditService(database.dataSource());
        autoLock = new AutoLockService(session);
        autoLock.start();
        new CrashHandler(session::lock).install();

        Application.setUserAgentStylesheet(new PrimerDark().getUserAgentStylesheet());

        FXMLLoader loader = new FXMLLoader(
                MorganaApp.class.getResource("/com/morgana/ui/common/shell.fxml"));
        loader.setControllerFactory(type -> new ShellController(session, audit));
        Parent shell = loader.load();
        ShellController controller = loader.getController();
        controller.navigator().show(Route.UNLOCK);

        Scene scene = new Scene(shell, 1000, 650);
        scene.addEventFilter(InputEvent.ANY, event -> autoLock.recordActivity());

        stage.setTitle("Morgana");
        stage.setMinWidth(800);
        stage.setMinHeight(550);
        stage.setScene(scene);
        stage.show();
    }

    /** Called by JavaFX when the window closes: lock and wipe first, then close the database. */
    @Override
    public void stop() {
        if (autoLock != null) {
            autoLock.close();
        }
        if (database != null) {
            database.close();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
