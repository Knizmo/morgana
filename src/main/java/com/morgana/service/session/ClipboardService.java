package com.morgana.service.session;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Copies usernames and passwords to the clipboard and clears them after a timeout (issue #15).
 *
 * <p>Rules:
 * <ul>
 *   <li>Copied text is cleared after {@value #DEFAULT_TIMEOUT_SECONDS} seconds by default.</li>
 *   <li>Clearing only happens if the clipboard still holds the value this service put there; if
 *       the user copied something else, that content is left untouched.</li>
 *   <li>The clipboard is cleared immediately when the vault locks and when the service is closed
 *       (screen left / app exit).</li>
 *   <li>Time comes from an injectable {@link Clock}; {@link #tick()} is public so tests can drive
 *       the timeout without sleeping.</li>
 * </ul>
 *
 * <p>The clipboard API takes {@code String}; the service necessarily creates a transient String
 * from a copied {@code char[]}. Caller-owned arrays are not wiped by this class.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class ClipboardService implements AutoCloseable {

    /** Default clear timeout. */
    public static final long DEFAULT_TIMEOUT_SECONDS = 20L;
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(DEFAULT_TIMEOUT_SECONDS);

    private static final long TICK_MILLIS = 1_000L;

    private final VaultSessionManager session;
    private final ClipboardAccess clipboard;
    private final Clock clock;
    private final Duration timeout;
    private final Runnable lockListener = this::clearNow;

    private String copiedValue;
    private Instant copiedAt;
    private boolean lockListenerAdded;
    private ScheduledExecutorService scheduler;

    /** Production constructor: system clipboard, system clock, 20-second timeout. */
    public ClipboardService(VaultSessionManager session) {
        this(session, new SystemClipboardAccess(), Clock.systemUTC(), DEFAULT_TIMEOUT);
    }

    /**
     * @param clipboard platform clipboard (or a fake in tests)
     * @param clock source of time; tests can advance it without sleeping
     * @param timeout clear delay after copying; must be positive
     */
    public ClipboardService(VaultSessionManager session, ClipboardAccess clipboard, Clock clock,
            Duration timeout) {
        this.session = Objects.requireNonNull(session, "session");
        this.clipboard = Objects.requireNonNull(clipboard, "clipboard");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        if (timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
    }

    /** Starts the background tick that clears expired clipboard content. Idempotent. */
    public synchronized void start() {
        if (scheduler != null) {
            return;
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "morgana-clipboard-clear");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.scheduleAtFixedRate(() -> {
            try {
                tick();
            } catch (Throwable failure) {
                clearNow(); // fail closed: never leave a copied secret behind
            }
        }, TICK_MILLIS, TICK_MILLIS, TimeUnit.MILLISECONDS);
    }

    /**
     * Puts {@code value} on the clipboard and starts the clear countdown.
     *
     * @throws IllegalArgumentException if {@code value} is empty
     */
    public synchronized void copyText(String value) {
        Objects.requireNonNull(value, "value");
        if (value.isEmpty()) {
            throw new IllegalArgumentException("clipboard text must not be empty");
        }
        clipboard.setText(value);
        copiedValue = value;
        copiedAt = clock.instant();
        if (!lockListenerAdded) {
            session.addLockListener(lockListener);
            lockListenerAdded = true;
        }
    }

    /**
     * Copies a secret from a {@code char[]}. The JavaFX clipboard API requires a String, so a
     * transient String is unavoidable; the caller keeps ownership of the array and must wipe it.
     */
    public void copySecret(char[] secret) {
        Objects.requireNonNull(secret, "secret");
        copyText(new String(secret));
    }

    /**
     * Evaluates the timeout; clears the clipboard if it still holds our copied value.
     *
     * @return {@code true} if the clipboard was cleared by this call
     */
    public synchronized boolean tick() {
        if (copiedValue == null) {
            return false;
        }
        Duration elapsed = Duration.between(copiedAt, clock.instant());
        if (elapsed.compareTo(timeout) < 0) {
            return false;
        }
        clearOwned();
        return true;
    }

    /** Clears the clipboard immediately if it still holds the value this service copied. */
    public synchronized void clearNow() {
        if (copiedValue != null) {
            clearOwned();
        }
    }

    /**
     * @return time left before the copied value expires, or {@link Duration#ZERO} when nothing is
     *     currently tracked
     */
    public synchronized Duration remaining() {
        if (copiedValue == null) {
            return Duration.ZERO;
        }
        Duration left = timeout.minus(Duration.between(copiedAt, clock.instant()));
        return left.isNegative() ? Duration.ZERO : left;
    }

    /** @return the timeout configured for this service */
    public Duration timeout() {
        return timeout;
    }

    /** Stops the timer and clears the clipboard if it still holds our copied value. */
    @Override
    public synchronized void close() {
        clearNow();
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
    }

    private void clearOwned() {
        String value = copiedValue;
        copiedValue = null;
        copiedAt = null;
        clipboard.clearIfEquals(value);
        if (lockListenerAdded) {
            session.removeLockListener(lockListener);
            lockListenerAdded = false;
        }
    }
}
