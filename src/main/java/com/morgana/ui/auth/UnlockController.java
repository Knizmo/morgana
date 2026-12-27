package com.morgana.ui.auth;

import com.morgana.service.session.VaultSessionManager;
import com.morgana.service.session.VaultTamperedException;
import com.morgana.ui.common.BackgroundTasks;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Objects;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;

/**
 * Controller for {@code auth/unlock.fxml}: vault creation (when no vault exists) and unlock.
 *
 * <p>Security behaviour (OWASP A07/A10, issue #13):
 * <ul>
 *   <li>Master passwords are read from the {@link PasswordField} into a {@code char[]}, the field
 *       is cleared immediately, and the array is wiped after use.</li>
 *   <li>Argon2id unlock/create runs through {@link BackgroundTasks} with a progress indicator.</li>
 *   <li>Authentication failures show one uniform generic message; a tampered vault shows
 *       {@link #ERROR_DAMAGED}. Exception text is never shown.</li>
 *   <li>After 3 consecutive failed unlocks the next attempt waits progressively longer.</li>
 *   <li>New vaults enforce {@link MasterPasswordPolicy}: at least 12 characters, zxcvbn score 3+.</li>
 * </ul>
 *
 * <p>Auto-lock needs no code here: the shell listens for lock and rebuilds this screen.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class UnlockController {

    /** Uniform error shown for every authentication unlock failure (wrong user or password). */
    public static final String ERROR_UNLOCK = "Invalid credentials.";
    /** Generic error for a damaged/tampered vault (VaultTamperedException), without details. */
    public static final String ERROR_DAMAGED = "The vault file is damaged.";
    /** Generic error when vault creation fails. */
    public static final String ERROR_CREATE = "Could not create the vault.";

    private final VaultSessionManager session;
    private final Navigator navigator;

    @FXML private VBox createBox;
    @FXML private TextField createUsername;
    @FXML private PasswordField createPassword;
    @FXML private PasswordField createConfirm;
    @FXML private Button createButton;

    @FXML private VBox unlockBox;
    @FXML private TextField unlockUsername;
    @FXML private PasswordField unlockPassword;
    @FXML private Button unlockButton;

    @FXML private ProgressIndicator progress;
    @FXML private Label errorLabel;

    private int failedAttempts;

    public UnlockController(VaultSessionManager session, Navigator navigator) {
        this.session = Objects.requireNonNull(session, "session");
        this.navigator = Objects.requireNonNull(navigator, "navigator");
    }

    @FXML
    private void initialize() {
        setBusy(false);
        try {
            boolean vaultExists = session.hasVault();
            showMode(vaultExists);
            if (vaultExists) {
                session.vaultUser().ifPresent(user -> unlockUsername.setText(user.username()));
                failedAttempts = session.failedUnlocksSinceLastUnlock();
                Platform.runLater(unlockPassword::requestFocus);
            } else {
                Platform.runLater(createUsername::requestFocus);
            }
        } catch (SQLException e) {
            // No internal details in the UI; just fail closed with buttons disabled.
            createButton.setDisable(true);
            unlockButton.setDisable(true);
            showError(ERROR_UNLOCK);
        }
    }

    @FXML
    private void onCreate() {
        clearError();
        String username = createUsername.getText() == null ? "" : createUsername.getText().trim();
        char[] password = readAndClear(createPassword);
        char[] confirm = readAndClear(createConfirm);
        boolean started = false;
        try {
            if (username.isEmpty()) {
                showError("Choose a username.");
                return;
            }
            if (!Arrays.equals(password, confirm)) {
                showError("The passwords do not match.");
                return;
            }
            switch (MasterPasswordPolicy.check(password)) {
                case TOO_SHORT -> {
                    showError("Master password must be at least 12 characters long.");
                    return;
                }
                case TOO_WEAK -> {
                    showError("Master password is too weak; choose something harder to guess.");
                    return;
                }
                case OK -> {
                    // acceptable
                }
            }
            setBusy(true);
            BackgroundTasks.run(() -> {
                try {
                    session.createVault(username, password);
                    return null;
                } finally {
                    wipe(password);
                }
            }, ignored -> {
                setBusy(false);
                navigator.show(Route.VAULT);
            }, error -> {
                setBusy(false);
                showError(ERROR_CREATE);
            });
            started = true;
        } finally {
            wipe(confirm);
            if (!started) {
                wipe(password);
            }
        }
    }

    @FXML
    private void onUnlock() {
        clearError();
        String username = unlockUsername.getText() == null ? "" : unlockUsername.getText().trim();
        char[] password = readAndClear(unlockPassword);
        if (username.isEmpty()) {
            wipe(password);
            showError(ERROR_UNLOCK);
            return;
        }
        long delayMillis = UnlockThrottle.delayMillisFor(failedAttempts);
        boolean started = false;
        try {
            setBusy(true);
            BackgroundTasks.run(() -> {
                try {
                    if (delayMillis > 0) {
                        Thread.sleep(delayMillis);
                    }
                    session.unlock(username, password);
                    return null;
                } finally {
                    wipe(password);
                }
            }, ignored -> {
                failedAttempts = 0;
                setBusy(false);
                navigator.show(Route.VAULT);
            }, error -> {
                setBusy(false);
                if (isTampered(error)) {
                    showError(ERROR_DAMAGED);
                } else {
                    failedAttempts++;
                    showError(ERROR_UNLOCK);
                }
                unlockPassword.requestFocus();
            });
            started = true;
        } finally {
            if (!started) {
                wipe(password);
            }
        }
    }

    private static boolean isTampered(Throwable error) {
        for (Throwable current = error; current != null; current = current.getCause()) {
            if (current instanceof VaultTamperedException) {
                return true;
            }
        }
        return false;
    }

    private void showMode(boolean hasVault) {
        createBox.setVisible(!hasVault);
        createBox.setManaged(!hasVault);
        unlockBox.setVisible(hasVault);
        unlockBox.setManaged(hasVault);
        createButton.setDefaultButton(!hasVault);
        unlockButton.setDefaultButton(hasVault);
    }

    private void setBusy(boolean busy) {
        progress.setVisible(busy);
        progress.setManaged(busy);
        createUsername.setDisable(busy);
        createPassword.setDisable(busy);
        createConfirm.setDisable(busy);
        createButton.setDisable(busy);
        unlockUsername.setDisable(busy);
        unlockPassword.setDisable(busy);
        unlockButton.setDisable(busy);
    }

    private void showError(String message) {
        errorLabel.setText(message);
    }

    private void clearError() {
        errorLabel.setText("");
    }

    private static char[] readAndClear(PasswordField field) {
        String text = field.getText();
        field.clear();
        return text == null ? new char[0] : text.toCharArray();
    }

    private static void wipe(char[] value) {
        if (value != null) {
            Arrays.fill(value, '\0');
        }
    }
}
