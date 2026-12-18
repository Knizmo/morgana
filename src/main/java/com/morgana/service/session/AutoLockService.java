package com.morgana.service.session;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Locks the vault after a period of inactivity and wipes key material on JVM shutdown.
 *
 * <p>Activity is reported by the UI/controllers through {@link #recordActivity()}; a scheduled tick
 * compares {@code clock.instant()} with the last activity and calls
 * {@link VaultSessionManager#lock()} once the timeout has elapsed. Locking wipes the DEK and every
 * cached secret (docs/CRYPTO_DESIGN.md Decision 5), and notifies the session's lock listeners so the
 * UI can return to the Unlock screen.
 *
 * <p>Time comes from an injectable {@link Clock} so the timeout is tested without sleeping. The
 * shutdown hook guarantees a wipe even if the user closes the window without locking.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class AutoLockService implements AutoCloseable {

    /** Default inactivity timeout. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofMinutes(2);

    /** How often the background tick runs. */
    public static final Duration TICK_INTERVAL = Duration.ofSeconds(1);

    private final VaultSessionManager session;
    private final Clock clock;
    private final Duration timeout;

    private volatile Instant lastActivity;
    private ScheduledExecutorService scheduler;
    private Thread shutdownHook;

    /** Production wiring: system clock, two-minute timeout. */
    public AutoLockService(VaultSessionManager session) {
        this(session, Clock.systemUTC(), DEFAULT_TIMEOUT);
    }

    /**
     * @param timeout inactivity period after which the vault locks; must be positive
     */
    public AutoLockService(VaultSessionManager session, Clock clock, Duration timeout) {
        this.session = Objects.requireNonNull(session, "session");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        if (timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.lastActivity = clock.instant();
    }

    /**
     * Starts the background tick and installs the JVM shutdown hook. Idempotent.
     *
     * <p>Not required for {@link #tick()}: that method is public so tests (and callers without a
     * scheduler) can drive the timeout deterministically.
     */
    public synchronized void start() {
        if (scheduler != null) {
            return;
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "morgana-auto-lock");
            thread.setDaemon(true);
            return thread;
        });
        long period = TICK_INTERVAL.toMillis();
        scheduler.scheduleAtFixedRate(this::runScheduledTick, period, period, TimeUnit.MILLISECONDS);
        installShutdownHook();
    }

    /** Records user activity, resetting the inactivity window. */
    public void recordActivity() {
        lastActivity = clock.instant();
    }

    /** The inactivity timeout. */
    public Duration timeout() {
        return timeout;
    }

    /** @return the time of the last recorded activity */
    public Instant lastActivity() {
        return lastActivity;
    }

    /**
     * Body of the scheduled task.
     *
     * <p>{@code ScheduledExecutorService.scheduleAtFixedRate} cancels <b>all</b> future runs if the
     * task throws once, which would leave the vault unlocked forever (fail-open). Swallowing no
     * error type here and locking directly keeps the timer alive and fails closed if anything in
     * the tick path breaks — a listener, {@code lock()}, or the clock itself.
     */
    void runScheduledTick() {
        try {
            tick();
        } catch (Throwable failure) {
            session.lock();
        }
    }

    /**
     * Evaluates the timeout: locks the vault if it is unlocked and the inactivity window elapsed.
     *
     * @return {@code true} if this call locked the vault
     */
    public boolean tick() {
        if (!session.isUnlocked()) {
            // Nothing to protect; keep the window fresh for the next unlock.
            lastActivity = clock.instant();
            return false;
        }
        Duration idle = Duration.between(lastActivity, clock.instant());
        if (idle.compareTo(timeout) < 0) {
            return false;
        }
        session.lock();
        lastActivity = clock.instant();
        return true;
    }

    private void installShutdownHook() {
        if (shutdownHook != null) {
            return;
        }
        shutdownHook = new Thread(session::lock, "morgana-shutdown-wipe");
        try {
            Runtime.getRuntime().addShutdownHook(shutdownHook);
        } catch (IllegalStateException alreadyShuttingDown) {
            // JVM is already shutting down: lock immediately instead of registering.
            session.lock();
            shutdownHook = null;
        }
    }

    private void removeShutdownHook() {
        if (shutdownHook == null) {
            return;
        }
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        } catch (IllegalStateException alreadyShuttingDown) {
            // Ignore: the hook is already running or the JVM is exiting.
        } finally {
            shutdownHook = null;
        }
    }

    /** Stops the scheduler, removes the shutdown hook, and locks (wiping secrets). */
    @Override
    public synchronized void close() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
        removeShutdownHook();
        session.lock();
    }
}
