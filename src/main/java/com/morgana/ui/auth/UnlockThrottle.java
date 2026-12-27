package com.morgana.ui.auth;

/**
 * Progressive delay for failed unlock attempts (OWASP A07, issue #13).
 *
 * <p>The first {@value #FREE_ATTEMPTS} failures are free; from the next attempt on the wait doubles
 * each time (1 s, 2 s, 4 s, ...) up to {@value #MAX_DELAY_MILLIS} ms. Pure logic so it can be tested
 * without sleeping.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class UnlockThrottle {

    /** Failures allowed before the delay starts. */
    public static final int FREE_ATTEMPTS = 3;

    /** Delay before the attempt after the third failure. */
    public static final long BASE_DELAY_MILLIS = 1_000L;

    /** Upper bound for the delay (30 seconds). */
    public static final long MAX_DELAY_MILLIS = 30_000L;

    private UnlockThrottle() {
    }

    /**
     * @param failedAttempts consecutive failed unlocks since the last success
     * @return how long the next unlock attempt must wait, in milliseconds
     * @throws IllegalArgumentException if {@code failedAttempts} is negative
     */
    public static long delayMillisFor(int failedAttempts) {
        if (failedAttempts < 0) {
            throw new IllegalArgumentException("failedAttempts must not be negative");
        }
        if (failedAttempts < FREE_ATTEMPTS) {
            return 0L;
        }
        int exponent = failedAttempts - FREE_ATTEMPTS;
        if (exponent >= 6) {
            return MAX_DELAY_MILLIS;
        }
        long delay = BASE_DELAY_MILLIS << exponent;
        return Math.min(delay, MAX_DELAY_MILLIS);
    }
}
