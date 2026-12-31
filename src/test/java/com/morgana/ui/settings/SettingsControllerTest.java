package com.morgana.ui.settings;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.Category;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.AuthenticationFailedException;
import com.morgana.service.session.VaultSessionManager;
import com.morgana.ui.common.FxToolkit;
import com.morgana.ui.common.Navigator;
import com.morgana.ui.common.Route;
import java.awt.GraphicsEnvironment;
import java.nio.file.Files;
import java.nio.file.Path;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;
import org.junit.jupiter.api.io.TempDir;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class SettingsControllerTest {

    private static final String PASSWORD = "correct horse battery";
    private static final String NEW_PASSWORD = "Purple-Tiger-Rides-42";

    @TempDir Path temp;
    private DatabaseConfig database;
    private VaultSessionManager session;
    private Navigator navigator;
    private FXMLLoader screen;

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @BeforeEach
    void openScreen() throws Exception {
        FxToolkit.start();
        database = DatabaseConfig.forFile(temp.resolve("test.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(
                database.dataSource(), new Argon2Params(8192, 1, 1, 32)); // fast, tests only
        session.createVault("user", PASSWORD.toCharArray());
        session.createEntry("Bank", "me", "secret".toCharArray(), null, Category.LOGIN);
        AuditService audit = new AuditService(database.dataSource());
        onFxThread(() -> {
            SettingsController.wrongPasswords = 0;
            navigator = new Navigator(new StackPane(), session, audit);
            navigator.show(Route.SETTINGS); // also proves the navigator can build this screen
            screen = new FXMLLoader(Route.class.getResource(Route.SETTINGS.fxmlPath()));
            screen.setControllerFactory(type -> new SettingsController(session, navigator, audit));
            return screen.load();
        });
    }

    @AfterEach
    void closeVault() {
        session.close();
        database.close();
    }

    @Test
    void exportsAndImportsABackup() throws Exception {
        Path file = temp.resolve("mine.morgana");

        assertTrue(export(file, PASSWORD).startsWith("Backup saved"));
        assertEquals("1 entry added to your vault.", importFrom(file, PASSWORD));

        assertEquals(2, session.getEntries().size());
        assertEquals("", text("#exportPassword"));
    }

    @Test
    void aWrongPasswordSavesNoFile() throws Exception {
        Path file = temp.resolve("mine.morgana");
        assertEquals("Wrong master password.", export(file, "wrong"));
        assertFalse(Files.exists(file));
    }

    @Test
    void neverReplacesAFileThatIsNotABackup() throws Exception {
        Path vault = temp.resolve("test.db");
        Path renamed = Files.writeString(temp.resolve("letter.morgana"), "my letter");
        byte[] before = Files.readAllBytes(vault);

        assertTrue(export(renamed, PASSWORD).contains("not a Morgana backup"));
        assertEquals("my letter", Files.readString(renamed));

        // Without the extension it is added, so the vault itself can never be the target.
        assertTrue(export(vault, PASSWORD).startsWith("Backup saved"));
        assertTrue(Files.exists(temp.resolve("test.db.morgana")));
        assertArrayEquals(before, Files.readAllBytes(vault));

        // The chooser asked about "test.db", so an existing "test.db.morgana" is not replaced.
        assertTrue(export(vault, PASSWORD).contains("already exists"));
    }

    @Test
    void aDamagedBackupOrWrongPasswordImportsNothing() throws Exception {
        Path file = temp.resolve("mine.morgana");
        export(file, PASSWORD);
        assertTrue(importFrom(file, "wrong").startsWith("Wrong password"));

        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length - 1] ^= 1;
        Files.write(file, bytes);
        assertTrue(importFrom(file, PASSWORD).startsWith("Wrong password"));

        assertEquals(1, session.getEntries().size());
    }

    @Test
    void changesTheMasterPassword() throws Exception {
        assertTrue(change(PASSWORD, NEW_PASSWORD, NEW_PASSWORD).startsWith("Master password changed"));

        session.lock();
        assertThrows(AuthenticationFailedException.class,
                () -> session.unlock("user", PASSWORD.toCharArray()));
        session.unlock("user", NEW_PASSWORD.toCharArray());
        assertEquals("secret", new String(session.getEntries().get(0).password()));
    }

    @Test
    void refusesABadNewPassword() throws Exception {
        assertTrue(change("", NEW_PASSWORD, NEW_PASSWORD).startsWith("Enter your current"));
        assertTrue(change(PASSWORD, NEW_PASSWORD, "other").contains("do not match"));
        assertTrue(change(PASSWORD, PASSWORD, PASSWORD).contains("the same"));
        assertTrue(change(PASSWORD, "short", "short").contains("at least 12"));
        assertTrue(change(PASSWORD, "passwordpassword", "passwordpassword").contains("easy to guess"));
        assertEquals("Wrong master password.", change("wrong", NEW_PASSWORD, NEW_PASSWORD));

        session.lock();
        session.unlock("user", PASSWORD.toCharArray()); // still the old one
    }

    @Test
    void slowsDownAfterThreeWrongPasswords() throws Exception {
        for (int i = 0; i < 3; i++) {
            change("wrong", NEW_PASSWORD, NEW_PASSWORD);
        }
        long start = System.nanoTime();
        assertTrue(change(PASSWORD, NEW_PASSWORD, NEW_PASSWORD).startsWith("Master password changed"));
        assertTrue(System.nanoTime() - start >= 1_000_000_000L);
        assertEquals(0, SettingsController.wrongPasswords);
    }

    @Test
    void lockingOrLeavingClearsTypedPasswords() throws Exception {
        type("#currentPassword", PASSWORD);
        session.lock();
        assertEquals("", text("#currentPassword")); // queued after the screen's own lock handler

        // A file chosen after the lock is ignored.
        Path file = temp.resolve("late.morgana");
        onFxThread(() -> {
            controller().exportTo(file);
            return null;
        });
        assertEquals("", text("#exportMessage"));
        assertFalse(Files.exists(file));
    }

    @Test
    void openingAnotherScreenClearsTypedPasswords() throws Exception {
        type("#newPassword", NEW_PASSWORD);
        onFxThread(() -> {
            navigator.show(Route.AUDIT_LOG);
            return null;
        });
        assertEquals("", text("#newPassword"));
    }

    private String export(Path file, String password) throws Exception {
        type("#exportPassword", password);
        return resultOf("#exportMessage", () -> controller().exportTo(file));
    }

    private String importFrom(Path file, String password) throws Exception {
        type("#importPassword", password);
        return resultOf("#importMessage", () -> controller().importFrom(file));
    }

    private String change(String current, String replacement, String repeated) throws Exception {
        type("#currentPassword", current);
        type("#newPassword", replacement);
        type("#repeatPassword", repeated);
        return resultOf("#changeMessage", () ->
                ((PasswordField) find("#repeatPassword")).fireEvent(new javafx.event.ActionEvent()));
    }

    private String resultOf(String messageId, Runnable action) throws Exception {
        onFxThread(() -> {
            ((Label) find(messageId)).setText("");
            action.run();
            return null;
        });
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (text(messageId).isEmpty()) {
            assertTrue(System.nanoTime() < deadline, "no result in " + messageId);
            Thread.sleep(20);
        }
        return text(messageId);
    }

    private void type(String id, String text) throws Exception {
        onFxThread(() -> {
            ((PasswordField) find(id)).setText(text);
            return null;
        });
    }

    private String text(String id) throws Exception {
        return onFxThread(() -> find(id) instanceof PasswordField field
                ? field.getText() : ((Label) find(id)).getText());
    }

    /** By fx:id: a scroll pane's content cannot be looked up before the window is shown. */
    private Node find(String id) {
        return (Node) screen.getNamespace().get(id.substring(1));
    }

    private SettingsController controller() {
        return screen.getController();
    }
}
