package com.morgana.ui.common;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import javafx.application.Platform;
import javafx.scene.control.Alert;

/**
 * Last line of defence: when an error reaches the top of any thread, lock the vault first and then
 * show a generic message (OWASP A10).
 *
 * <p>Exception messages are never shown or printed, because they can contain secrets, SQL or file
 * paths. Only the error type and code locations go to the console, for developers.
 */
public final class CrashHandler implements Thread.UncaughtExceptionHandler {

    private static final AtomicBoolean DIALOG_OPEN = new AtomicBoolean();

    private final Runnable lockVault;
    private final Runnable showMessage;

    public CrashHandler(Runnable lockVault) {
        this(lockVault, () -> Platform.runLater(() -> showError(
                "Something went wrong. Your vault has been locked to keep it safe.")));
    }

    /** Package-visible so tests can run without a window. */
    CrashHandler(Runnable lockVault, Runnable showMessage) {
        this.lockVault = Objects.requireNonNull(lockVault, "lockVault");
        this.showMessage = Objects.requireNonNull(showMessage, "showMessage");
    }

    /** Covers every thread without its own handler, including the JavaFX thread. */
    public void install() {
        Thread.setDefaultUncaughtExceptionHandler(this);
    }

    @Override
    public void uncaughtException(Thread thread, Throwable error) {
        try {
            lockVault.run(); // always first
        } finally {
            printLocation(error);
            showMessage.run();
        }
    }

    /** Prints the error types and code locations, but never the messages. */
    public static void printLocation(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            System.err.println("Unexpected error: " + t.getClass().getName());
            for (StackTraceElement line : t.getStackTrace()) {
                System.err.println("    at " + line);
            }
        }
    }

    /** Shows a message and waits. If an error dialog is already open, it does nothing. */
    public static void showError(String message) {
        if (!DIALOG_OPEN.compareAndSet(false, true)) {
            return; // a repeating error must not stack up dialogs
        }
        try {
            Alert alert = new Alert(Alert.AlertType.ERROR, message);
            alert.setTitle("Morgana");
            alert.setHeaderText(null);
            alert.showAndWait();
        } finally {
            DIALOG_OPEN.set(false);
        }
    }
}
