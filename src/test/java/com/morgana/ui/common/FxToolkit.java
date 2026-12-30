package com.morgana.ui.common;

import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;

/** Starts JavaFX once for all UI tests; a second {@code Platform.startup} would throw. */
public final class FxToolkit {

    private FxToolkit() {
    }

    public static void start() {
        try {
            Platform.startup(() -> { });
        } catch (IllegalStateException alreadyStarted) {
            // Another test class in this JVM started it.
        }
        Platform.setImplicitExit(false); // closing a test's last window must not stop JavaFX
    }

    /** Runs {@code action} on the JavaFX thread and returns its result. */
    public static <T> T onFxThread(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(10, TimeUnit.SECONDS);
    }
}
