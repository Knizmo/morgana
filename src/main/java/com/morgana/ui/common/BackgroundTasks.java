package com.morgana.ui.common;

import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
import javafx.concurrent.Task;

/** Runs slow work off the JavaFX thread, so the window never freezes. */
public final class BackgroundTasks {

    private BackgroundTasks() {
    }

    /**
     * Runs {@code work} on a background thread, then exactly one callback on the JavaFX thread.
     *
     * @param work the slow part; it must not touch any UI control
     * @param onSuccess receives the result and may update the UI
     * @param onError receives the failure; show a generic message, never its details
     */
    public static <T> void run(Callable<T> work, Consumer<T> onSuccess, Consumer<Throwable> onError) {
        Objects.requireNonNull(work, "work");
        Objects.requireNonNull(onSuccess, "onSuccess");
        Objects.requireNonNull(onError, "onError");

        Task<T> task = new Task<>() {
            @Override
            protected T call() throws Exception {
                return work.call();
            }
        };
        task.setOnSucceeded(event -> onSuccess.accept(task.getValue()));
        task.setOnFailed(event -> onError.accept(task.getException()));

        Thread thread = new Thread(task, "morgana-background");
        thread.setDaemon(true); // a running task must not keep the app alive after the window closes
        thread.start();
    }
}
