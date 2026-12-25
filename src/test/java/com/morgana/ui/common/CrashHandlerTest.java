package com.morgana.ui.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CrashHandlerTest {

    private final List<String> steps = new ArrayList<>();
    private final ByteArrayOutputStream console = new ByteArrayOutputStream();
    private PrintStream originalErr;

    @BeforeEach
    void captureConsole() {
        originalErr = System.err;
        System.setErr(new PrintStream(console, true));
    }

    @AfterEach
    void restoreConsole() {
        System.setErr(originalErr);
    }

    @Test
    void locksTheVaultBeforeShowingTheMessage() {
        CrashHandler handler = new CrashHandler(() -> steps.add("lock"), () -> steps.add("message"));

        handler.uncaughtException(Thread.currentThread(), new RuntimeException());

        assertEquals(List.of("lock", "message"), steps);
    }

    @Test
    void showsTheMessageEvenIfLockingFails() {
        CrashHandler handler = new CrashHandler(
                () -> { throw new IllegalStateException(); }, () -> steps.add("message"));

        assertThrows(IllegalStateException.class,
                () -> handler.uncaughtException(Thread.currentThread(), new RuntimeException()));

        assertEquals(List.of("message"), steps);
    }

    @Test
    void neverPrintsExceptionMessages() {
        CrashHandler.printLocation(
                new RuntimeException("secret-123", new IllegalStateException("secret-456")));

        String printed = console.toString();
        assertTrue(printed.contains("RuntimeException"));
        assertTrue(printed.contains("IllegalStateException"), "the cause is useful to developers");
        assertFalse(printed.contains("secret-"), "messages can contain secrets");
    }
}
