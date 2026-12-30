package com.morgana.ui.common;

import static com.morgana.ui.common.FxToolkit.onFxThread;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.awt.GraphicsEnvironment;
import java.util.concurrent.atomic.AtomicInteger;
import javafx.scene.control.Dialog;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIf;

/** Needs a screen, so it is skipped on machines without one. */
@DisabledIf("noScreen")
class UserActivityTest {

    static boolean noScreen() {
        return GraphicsEnvironment.isHeadless();
    }

    @Test
    void typingInADialogCounts() throws Exception {
        FxToolkit.start();
        AtomicInteger inputs = new AtomicInteger();
        int counted = onFxThread(() -> {
            UserActivity.onEveryInput(inputs::incrementAndGet);
            Dialog<Void> dialog = new Dialog<>();
            TextField field = new TextField();
            dialog.getDialogPane().setContent(field);
            dialog.show();
            int before = inputs.get();
            field.fireEvent(new KeyEvent(KeyEvent.KEY_PRESSED, "a", "a", KeyCode.A,
                    false, false, false, false));
            int after = inputs.get();
            dialog.setResult(null);
            dialog.getDialogPane().getScene().getWindow().hide();
            return after - before;
        });
        assertEquals(1, counted);
    }
}
