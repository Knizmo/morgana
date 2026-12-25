package com.morgana.ui.auth;

import java.util.Optional;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.PasswordField;
import javafx.stage.Window;

/**
 * Modal prompt that asks the user to re-enter the master password before a sensitive action
 * (OWASP A07, issue #13): exporting the vault or changing the master password.
 *
 * <p>The password is read as a {@code char[]} and the field is cleared immediately; the caller owns
 * the returned array and must wipe it after use. The session/crypto services still verify the
 * password (<code>BackupService.exportTo</code>, <code>VaultSessionManager.changeMasterPassword</code>).
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class MasterPasswordDialog {

    private MasterPasswordDialog() {
    }

    /**
     * Shows a modal prompt owned by {@code owner}.
     *
     * @param action short description inserted into the header, e.g. "export the vault"
     * @return the entered password as {@code char[]} (caller must wipe), or {@code null} if
     *     cancelled
     */
    public static char[] ask(Window owner, String action) {
        PasswordField field = new PasswordField();
        field.setPromptText("Master password");
        Dialog<char[]> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle("Morgana");
        dialog.setHeaderText("Enter your master password to " + action + ".");
        dialog.getDialogPane().setContent(field);
        ButtonType confirm = new ButtonType("Confirm", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(confirm, ButtonType.CANCEL);
        dialog.setResultConverter(button -> {
            if (button != confirm) {
                return null;
            }
            String text = field.getText();
            return text == null ? null : text.toCharArray();
        });
        try {
            Optional<char[]> result = dialog.showAndWait();
            return result.orElse(null);
        } finally {
            field.clear();
        }
    }
}
