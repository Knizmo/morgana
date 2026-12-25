package com.morgana.ui.common;

import com.morgana.service.session.VaultSessionManager;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.util.Objects;
import javafx.beans.property.ReadOnlyObjectProperty;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.layout.Pane;

/**
 * Switches the screen shown in the shell's content area.
 *
 * <p>Screens are loaded fresh on every visit and never cached, so the navigator keeps no
 * reference to a screen that displayed decrypted data. Call it from the JavaFX thread only.
 */
public final class Navigator {

    private static final String PLACEHOLDER = "/com/morgana/ui/common/placeholder.fxml";

    private final Pane content;
    private final VaultSessionManager session;

    private final ReadOnlyObjectWrapper<Route> currentRoute = new ReadOnlyObjectWrapper<>();

    /**
     * @param content the area whose children are replaced by the current screen
     * @param session handed to every screen controller
     */
    public Navigator(Pane content, VaultSessionManager session) {
        this.content = Objects.requireNonNull(content, "content");
        this.session = Objects.requireNonNull(session, "session");
    }

    /** Loads the route's screen and shows it in place of the current one. */
    public void show(Route route) {
        content.getChildren().setAll(load(route));
        currentRoute.set(route);
    }

    /** The screen being shown; the shell watches it to update the title and menu. */
    public ReadOnlyObjectProperty<Route> currentRouteProperty() {
        return currentRoute.getReadOnlyProperty();
    }

    private Parent load(Route route) {
        URL fxml = Navigator.class.getResource(route.fxmlPath());
        if (fxml == null) {
            fxml = Navigator.class.getResource(PLACEHOLDER); // screen not built yet
        }
        try {
            return FXMLLoader.load(fxml, null, null, this::createController);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not load screen " + route, e);
        }
    }

    /** Every screen controller needs a public {@code (VaultSessionManager, Navigator)} constructor. */
    private Object createController(Class<?> type) {
        try {
            return type.getConstructor(VaultSessionManager.class, Navigator.class)
                    .newInstance(session, this);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Could not create controller " + type.getName(), e);
        }
    }
}
