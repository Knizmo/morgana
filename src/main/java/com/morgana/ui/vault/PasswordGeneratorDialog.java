package com.morgana.ui.vault;

import com.morgana.service.session.PasswordGenerator;
import java.util.Objects;
import javafx.beans.binding.Bindings;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.Spinner;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;

/**
 * Dialog for the password generator (#17), opened from the add/edit entry dialog.
 *
 * <p>Two modes: a random password with length and character-class options, or a passphrase of
 * random words. Returns the generated secret as {@code char[]}; the caller wipes it after copying
 * it into the password field.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
final class PasswordGeneratorDialog {

    private static final String MODE_PASSWORD = "Password";
    private static final String MODE_PASSPHRASE = "Passphrase";

    private PasswordGeneratorDialog() {
    }

    /** Builds the dialog; the caller sets the owner and calls {@code showAndWait()}. */
    static Dialog<char[]> create(PasswordGenerator generator) {
        Objects.requireNonNull(generator, "generator");
        Dialog<char[]> dialog = new Dialog<>();
        dialog.setTitle("Generate password");
        dialog.setHeaderText(null);
        ButtonType use = new ButtonType("Use password", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().getButtonTypes().addAll(use, ButtonType.CANCEL);

        ComboBox<String> mode = new ComboBox<>(
                FXCollections.observableArrayList(MODE_PASSWORD, MODE_PASSPHRASE));
        mode.setValue(MODE_PASSWORD);

        Spinner<Integer> length = new Spinner<>(
                PasswordGenerator.MIN_LENGTH, PasswordGenerator.MAX_LENGTH,
                PasswordGenerator.DEFAULT_LENGTH);
        CheckBox lowercase = new CheckBox("Lowercase letters (a-z)");
        lowercase.setSelected(true);
        CheckBox uppercase = new CheckBox("Uppercase letters (A-Z)");
        uppercase.setSelected(true);
        CheckBox digits = new CheckBox("Digits (0-9)");
        digits.setSelected(true);
        CheckBox symbols = new CheckBox("Symbols");
        symbols.setSelected(true);

        VBox passwordBox = new VBox(8,
                new Label("Length"), length, lowercase, uppercase, digits, symbols);
        Spinner<Integer> words = new Spinner<>(PasswordGenerator.MIN_PASSPHRASE_WORDS, 16,
                PasswordGenerator.DEFAULT_PASSPHRASE_WORDS);
        VBox passphraseBox = new VBox(8,
                new Label("Words"), words, new Label("Words are joined with '-'."));
        passphraseBox.setVisible(false);
        passphraseBox.setManaged(false);

        mode.valueProperty().addListener((obs, oldValue, value) -> {
            boolean passwordMode = MODE_PASSWORD.equals(value);
            passwordBox.setVisible(passwordMode);
            passwordBox.setManaged(passwordMode);
            passphraseBox.setVisible(!passwordMode);
            passphraseBox.setManaged(!passwordMode);
        });

        GridPane grid = new GridPane();
        grid.setHgap(12);
        grid.setVgap(8);
        grid.setPadding(new Insets(16));
        grid.add(new Label("Mode"), 0, 0);
        grid.add(mode, 1, 0);
        grid.add(passwordBox, 1, 1);
        grid.add(passphraseBox, 1, 1);
        dialog.getDialogPane().setContent(grid);

        Button useButton = (Button) dialog.getDialogPane().lookupButton(use);
        useButton.disableProperty().bind(Bindings.createBooleanBinding(() -> {
            if (!MODE_PASSWORD.equals(mode.getValue())) {
                return false;
            }
            int selected = (lowercase.isSelected() ? 1 : 0)
                    + (uppercase.isSelected() ? 1 : 0)
                    + (digits.isSelected() ? 1 : 0)
                    + (symbols.isSelected() ? 1 : 0);
            Integer lengthValue = length.getValue();
            return selected == 0 || lengthValue == null || lengthValue < selected;
        }, mode.valueProperty(), length.valueProperty(), lowercase.selectedProperty(),
                uppercase.selectedProperty(), digits.selectedProperty(), symbols.selectedProperty()));

        dialog.setResultConverter(button -> {
            if (button != use) {
                return null;
            }
            if (MODE_PASSWORD.equals(mode.getValue())) {
                return generator.generate(new PasswordGenerator.Options(length.getValue(),
                        lowercase.isSelected(), uppercase.isSelected(), digits.isSelected(),
                        symbols.isSelected()));
            }
            return generator.generatePassphrase(words.getValue());
        });
        return dialog;
    }
}
