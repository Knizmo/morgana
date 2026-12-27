package com.morgana.ui.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class UnlockThrottleTest {

    @Test
    void firstThreeFailuresHaveNoDelay() {
        assertEquals(0, UnlockThrottle.delayMillisFor(0));
        assertEquals(0, UnlockThrottle.delayMillisFor(1));
        assertEquals(0, UnlockThrottle.delayMillisFor(2));
    }

    @Test
    void delayStartsAfterThreeFailuresAndIncreases() {
        long third = UnlockThrottle.delayMillisFor(3);
        long fourth = UnlockThrottle.delayMillisFor(4);
        long fifth = UnlockThrottle.delayMillisFor(5);

        assertTrue(third > 0);
        assertTrue(fourth > third);
        assertTrue(fifth > fourth);
        assertEquals(UnlockThrottle.BASE_DELAY_MILLIS, third);
    }

    @Test
    void delayIsCapped() {
        assertEquals(UnlockThrottle.MAX_DELAY_MILLIS, UnlockThrottle.delayMillisFor(50));
        assertEquals(UnlockThrottle.MAX_DELAY_MILLIS, UnlockThrottle.delayMillisFor(1000));
    }

    @Test
    void rejectsNegativeFailureCount() {
        assertThrows(IllegalArgumentException.class, () -> UnlockThrottle.delayMillisFor(-1));
    }
}
