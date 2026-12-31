package com.morgana.ui.common;

import com.morgana.service.audit.AuditService;
import com.morgana.service.session.VaultSessionManager;
import java.util.List;
import java.util.Objects;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/** Controls the app shell: the side menu, the screen title and the content area. */
public final class ShellController {

    private static final List<Route> MENU_ROUTES =
            List.of(Route.VAULT, Route.DASHBOARD, Route.AUDIT_LOG, Route.IMPORT, Route.SETTINGS);

    @FXML private VBox menu;
    @FXML private VBox menuItems;
    @FXML private Label title;
    @FXML private StackPane content;

    private final VaultSessionManager session;
    private final AuditService audit;
    private Navigator navigator;

    public ShellController(VaultSessionManager session, AuditService audit) {
        this.session = Objects.requireNonNull(session, "session");
        this.audit = Objects.requireNonNull(audit, "audit");
    }

    /** Called by JavaFX once the {@code @FXML} fields above are filled in. */
    @FXML
    private void initialize() {
        navigator = new Navigator(content, session, audit);
        // Auto-lock runs on its own thread, so go back to the JavaFX thread to change the screen.
        session.addLockListener(() -> Platform.runLater(() -> navigator.show(Route.UNLOCK)));

        title.textProperty().bind(navigator.currentRouteProperty().map(Route::title));

        // No menu on the unlock screen: there is nowhere to go while the vault is locked.
        menu.visibleProperty().bind(navigator.currentRouteProperty().isNotEqualTo(Route.UNLOCK));
        menu.managedProperty().bind(menu.visibleProperty());

        ToggleGroup group = new ToggleGroup();
        for (Route route : MENU_ROUTES) {
            menuItems.getChildren().add(menuButton(route, group));
        }
    }

    public Navigator navigator() {
        return navigator;
    }

    @FXML
    private void onLock() {
        session.lock(); // wipes the key and passwords; the lock listener then shows Unlock
    }

    private ToggleButton menuButton(Route route, ToggleGroup group) {
        ToggleButton button = new ToggleButton(route.title());
        button.setToggleGroup(group);
        button.setMaxWidth(Double.MAX_VALUE);
        button.setAlignment(Pos.CENTER_LEFT);
        button.setOnAction(event -> {
            // Loading the current screen again would leave the old copy alive, with its passwords.
            if (navigator.currentRouteProperty().get() != route) {
                navigator.show(route);
            }
            button.setSelected(true); // clicking the current item would otherwise deselect it
        });
        // Highlight follows the current screen, including when code (not a click) changes it.
        navigator.currentRouteProperty().addListener((obs, old, now) -> button.setSelected(now == route));
        return button;
    }
}
