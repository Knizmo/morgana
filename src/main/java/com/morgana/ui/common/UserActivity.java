package com.morgana.ui.common;

import java.util.Objects;
import javafx.collections.ListChangeListener;
import javafx.event.EventHandler;
import javafx.scene.input.InputEvent;
import javafx.stage.Window;

/**
 * Reports every key press, click and mouse move in any window of the app, so that typing in a
 * dialog counts as activity for auto-lock just like typing in the main window.
 */
public final class UserActivity {

    private UserActivity() {
    }

    /** Call on the JavaFX thread, before the first window opens. */
    public static void onEveryInput(Runnable action) {
        Objects.requireNonNull(action, "action");
        EventHandler<InputEvent> handler = event -> action.run();
        Window.getWindows().addListener((ListChangeListener<Window>) change -> {
            while (change.next()) {
                for (Window window : change.getAddedSubList()) {
                    window.addEventFilter(InputEvent.ANY, handler);
                }
            }
        });
    }
}
