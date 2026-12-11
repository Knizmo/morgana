package com.morgana;

import static org.junit.jupiter.api.Assertions.assertTrue;

import javafx.application.Application;
import org.junit.jupiter.api.Test;

class BuildSmokeTest {

    @Test
    void runsOnJava21OrNewer() {
        assertTrue(Runtime.version().feature() >= 21, "Morgana needs Java 21+");
    }

    @Test
    void entryPointIsAJavaFxApplication() {
        assertTrue(Application.class.isAssignableFrom(MorganaApp.class));
    }
}
