package com.morgana.ui.settings;

import com.morgana.service.audit.AuditService;
import com.morgana.service.session.AuthenticationFailedException;
import com.morgana.service.session.BackupService;
import com.morgana.service.session.InvalidBackupException;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.service.session.VaultTamperedException;
import com.morgana.ui.auth.MasterPasswordPolicy;
import com.morgana.ui.auth.UnlockThrottle;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import javafx.application.Platform;
import javafx.beans.value.ChangeListener;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.stage.FileChooser;

/**
 * Controller for {@code settings/settings.fxml}: encrypted backup and master password change (#69).
 *
 * <p>The master password is asked for every time and never remembered. The forms are part of the
 * screen, not dialogs, so nothing stays open when the vault locks. All crypto and database work is
 * done by {@link BackupService} and {@link VaultSessionManager}.
 */
public final class SettingsController {

    static final String EXTENSION = ".morgana";

    /** The first bytes of every backup file (docs/CRYPTO_DESIGN.md, section 6). */
    private static final byte[] BACKUP_START = "MORGANAB".getBytes(StandardCharsets.US_ASCII);

    /**
     * Wrong master passwords in a row. Static because this screen is rebuilt on every visit, and
     * leaving it must not give someone new free attempts. Only touched on the JavaFX thread.
     */
    static int wrongPasswords;

    private final VaultSessionManager session;
    private final Navigator navigator;
    private final BackupService backups;

    @FXML private Node forms;
    @FXML private Node progress;

    @FXML private PasswordField exportPassword;
    @FXML private Label exportMessage;

    @FXML private PasswordField importPassword;
    @FXML private Label importMessage;

    @FXML private PasswordField currentPassword;
    @FXML private PasswordField newPassword;
    @FXML private PasswordField repeatPassword;
    @FXML private Label changeMessage;

    private final Runnable lockListener = () -> Platform.runLater(this::leave);
    private final ChangeListener<Route> routeListener = (route, old, now) -> {
        if (now != Route.SETTINGS) {
            leave();
        }
    };
    private volatile boolean left; // also read by the background task

    public SettingsController(VaultSessionManager session, Navigator navigator, AuditService audit) {
        this.session = Objects.requireNonNull(session, "session");
        this.navigator = Objects.requireNonNull(navigator, "navigator");
        this.backups = new BackupService(session, Objects.requireNonNull(audit, "audit"));
    }

    @FXML
    private void initialize() {
        session.addLockListener(lockListener);
        navigator.currentRouteProperty().addListener(routeListener);
        for (Label message : List.of(exportMessage, importMessage, changeMessage)) {
            message.managedProperty().bind(message.textProperty().isNotEmpty());
        }
        progress.setVisible(false);
    }

    // --- Export ----------------------------------------------------------------------------

    @FXML
    private void onExport() {
        clearMessages();
        if (exportPassword.getText().isEmpty()) {
            showError(exportMessage, "Enter your master password first.");
            return;
        }
        FileChooser chooser = chooser("Save the backup");
        chooser.setInitialFileName("morgana-backup-" + LocalDate.now() + EXTENSION);
        File chosen = chooser.showSaveDialog(forms.getScene().getWindow());
        if (chosen != null) {
            exportTo(chosen.toPath());
        }
    }

    void exportTo(Path chosen) {
        if (left) {
            return; // the vault locked while the file chooser was open
        }
        boolean named = chosen.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(EXTENSION);
        Path file = named ? chosen : chosen.resolveSibling(chosen.getFileName() + EXTENSION);
        if (!named && Files.exists(file)) {
            // The file chooser asked about the name without the extension, not about this file.
            showError(exportMessage, file.getFileName() + " already exists. Choose another name.");
            return;
        }
        // Protects the vault database, and any other file, from being replaced by a backup.
        if (Files.exists(file) && !isBackup(file)) {
            showError(exportMessage, "That file is not a Morgana backup, so it was not replaced."
                    + " Choose another name.");
            return;
        }
        char[] password = take(exportPassword);
        run(exportMessage, true, () -> {
            backups.exportTo(file, password);
            return "Backup saved: " + file.toAbsolutePath()
                    + "\nIt opens with your current master password, even if you change it later.";
        }, "The backup could not be saved.", password);
    }

    private static boolean isBackup(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            return Arrays.equals(in.readNBytes(BACKUP_START.length), BACKUP_START);
        } catch (IOException e) {
            return false;
        }
    }

    // --- Import ----------------------------------------------------------------------------

    @FXML
    private void onImport() {
        clearMessages();
        if (importPassword.getText().isEmpty()) {
            showError(importMessage, "Enter the password of the backup first.");
            return;
        }
        File chosen = chooser("Choose a backup").showOpenDialog(forms.getScene().getWindow());
        if (chosen != null) {
            importFrom(chosen.toPath());
        }
    }

    void importFrom(Path file) {
        if (left) {
            return;
        }
        char[] password = take(importPassword);
        run(importMessage, false, () -> {
            int added = backups.importFrom(file, password);
            return added == 1 ? "1 entry added to your vault." : added + " entries added to your vault.";
        }, "The backup could not be imported. Check your vault before you try again.", password);
    }

    // --- Master password -------------------------------------------------------------------

    @FXML
    private void onChangePassword() {
        clearMessages();
        char[] current = take(currentPassword);
        char[] replacement = take(newPassword);
        char[] repeated = take(repeatPassword);
        String problem = problemWith(current, replacement, repeated);
        wipe(repeated);
        if (problem != null) {
            wipe(current);
            wipe(replacement);
            showError(changeMessage, problem);
            return;
        }
        run(changeMessage, true, () -> {
            session.changeMasterPassword(current, replacement);
            return "Master password changed. Older backups still open with the old password:"
                    + " export a new backup and delete the old ones.";
        }, "The master password could not be changed.", current, replacement);
    }

    private static String problemWith(char[] current, char[] replacement, char[] repeated) {
        if (current.length == 0) {
            return "Enter your current master password.";
        }
        if (!Arrays.equals(replacement, repeated)) {
            return "The new passwords do not match.";
        }
        if (Arrays.equals(current, replacement)) {
            return "The new password is the same as the current one.";
        }
        // The session only refuses an empty password: the policy must be checked here.
        return switch (MasterPasswordPolicy.check(replacement)) {
            case OK -> null;
            case TOO_SHORT -> "The new password needs at least " + MasterPasswordPolicy.MIN_LENGTH
                    + " characters.";
            case TOO_WEAK -> "The new password is too easy to guess.";
        };
    }

    // --- Shared ----------------------------------------------------------------------------

    /**
     * Runs {@code work} in the background and shows the text it returns.
     *
     * @param checksMasterPassword wrong passwords are counted, and slow down the next attempt
     * @param failure shown for an unexpected error; never the error's own text
     * @param secrets wiped when the work ends, whatever happens
     */
    private void run(Label message, boolean checksMasterPassword, Callable<String> work,
            String failure, char[]... secrets) {
        long delay = checksMasterPassword ? UnlockThrottle.delayMillisFor(wrongPasswords) : 0;
        if (checksMasterPassword) {
            wrongPasswords++; // counted before the result, so parallel attempts gain nothing
        }
        setBusy(true);
        BackgroundTasks.run(() -> {
            try {
                Thread.sleep(delay);
                if (left) {
                    throw new CancellationException();
                }
                return work.call();
            } finally {
                for (char[] secret : secrets) {
                    wipe(secret);
                }
            }
        }, text -> {
            if (checksMasterPassword) {
                wrongPasswords = 0;
            }
            setBusy(false);
            show(message, text, "success");
        }, error -> {
            if (checksMasterPassword && !(error instanceof AuthenticationFailedException)) {
                wrongPasswords = Math.max(0, wrongPasswords - 1); // it was not a wrong password
            }
            setBusy(false);
            showError(message, explain(error, failure));
        });
    }

    private static String explain(Throwable error, String failure) {
        if (error instanceof AuthenticationFailedException) {
            return "Wrong master password.";
        }
        if (error instanceof InvalidBackupException) {
            return "Wrong password, or the file is damaged or not a Morgana backup."
                    + " Nothing was imported.";
        }
        if (error instanceof VaultTamperedException) {
            return "The vault file is damaged.";
        }
        if (error instanceof IOException) {
            return failure + " Check that the file and folder can be used and the disk is not full.";
        }
        return failure;
    }

    private static FileChooser chooser(String title) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(title);
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Morgana backup", "*" + EXTENSION));
        return chooser;
    }

    /** The vault locked or another screen was opened: this one is gone for good. */
    private void leave() {
        left = true;
        for (PasswordField field : List.of(exportPassword, importPassword, currentPassword,
                newPassword, repeatPassword)) {
            field.clear();
        }
        session.removeLockListener(lockListener);
        navigator.currentRouteProperty().removeListener(routeListener);
    }

    private void setBusy(boolean busy) {
        forms.setDisable(busy);
        progress.setVisible(busy);
    }

    private void clearMessages() {
        exportMessage.setText("");
        importMessage.setText("");
        changeMessage.setText("");
    }

    private static void showError(Label message, String text) {
        show(message, text, "danger");
    }

    private static void show(Label message, String text, String style) {
        message.getStyleClass().removeAll("success", "danger");
        message.getStyleClass().add(style);
        message.setText(text);
    }

    private static char[] take(PasswordField field) {
        char[] password = field.getText().toCharArray();
        field.clear();
        return password;
    }

    private static void wipe(char[] secret) {
        Arrays.fill(secret, '\0');
    }
}
