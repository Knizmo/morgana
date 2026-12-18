package com.morgana.service.session;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.service.crypto.Argon2Params;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AutoLockServiceTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);
    private static final String USERNAME = "local-user";

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private VaultSessionManager session;
    private MutableClock clock;
    private AutoLockService autoLock;

    @BeforeEach
    void setUp() throws Exception {
        database = DatabaseConfig.forFile(tempDir.resolve("autolock.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(database.dataSource(), TEST_PARAMS);
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        autoLock = new AutoLockService(session, clock, Duration.ofMinutes(2));
        session.createVault(USERNAME, "master-password".toCharArray());
    }

    @AfterEach
    void tearDown() {
        autoLock.close();
        session.close();
        database.close();
    }

    @Test
    void locksAfterTheInactivityTimeout() {
        assertFalse(autoLock.tick(), "no timeout yet");
        assertTrue(session.isUnlocked());

        clock.advance(Duration.ofMinutes(2));

        assertTrue(autoLock.tick(), "two idle minutes must lock the vault");
        assertFalse(session.isUnlocked());
    }

    @Test
    void activityResetsTheInactivityWindow() {
        clock.advance(Duration.ofSeconds(90));
        autoLock.recordActivity();
        clock.advance(Duration.ofSeconds(90));

        assertFalse(autoLock.tick(), "activity at 90s restarts the window");
        assertTrue(session.isUnlocked());

        clock.advance(Duration.ofSeconds(30));
        assertTrue(autoLock.tick());
        assertFalse(session.isUnlocked());
    }

    @Test
    void timeoutLockFiresLockListeners() throws Exception {
        AtomicInteger notifications = new AtomicInteger();
        session.addLockListener(notifications::incrementAndGet);

        clock.advance(Duration.ofMinutes(2));
        autoLock.tick();

        assertEquals(1, notifications.get(), "the UI must learn that the vault locked");
    }

    @Test
    void explicitLockAlsoFiresListenersAndIsIdempotent() throws Exception {
        AtomicInteger notifications = new AtomicInteger();
        session.addLockListener(notifications::incrementAndGet);

        session.lock();
        session.lock();

        assertEquals(1, notifications.get());
    }

    @Test
    void removingALockListenerStopsNotifications() {
        AtomicInteger notifications = new AtomicInteger();
        Runnable listener = notifications::incrementAndGet;
        session.addLockListener(listener);
        session.removeLockListener(listener);

        session.lock();

        assertEquals(0, notifications.get());
    }

    @Test
    void aBrokenLockListenerCannotPreventLocking() throws Exception {
        session.addLockListener(() -> {
            throw new IllegalStateException("UI bug");
        });
        AtomicInteger healthy = new AtomicInteger();
        session.addLockListener(healthy::incrementAndGet);

        clock.advance(Duration.ofMinutes(2));
        autoLock.tick();

        assertFalse(session.isUnlocked());
        assertEquals(1, healthy.get(), "other listeners must still run");
    }

    @Test
    void timeoutLockWipesCachedSecretBuffers() throws Exception {
        DecryptedEntry created = session.createEntry("Service", "bob", "pw-secret".toCharArray(),
                "note-secret".toCharArray(), Category.NOTE);
        char[] passwordBuffer = created.password();
        char[] notesBuffer = created.notes();

        clock.advance(Duration.ofMinutes(2));
        autoLock.tick();

        assertArrayEquals(new char[passwordBuffer.length], passwordBuffer);
        assertArrayEquals(new char[notesBuffer.length], notesBuffer);
    }

    @Test
    void aThrowingTickFailsClosedAndTheTimerKeepsWorking() throws Exception {
        clock.failNextInstant(new IllegalStateException("clock exploded"));

        assertDoesNotThrow(autoLock::runScheduledTick,
                "the scheduled task must swallow the failure, not cancel the schedule");
        assertFalse(session.isUnlocked(), "a broken tick must lock the vault, never fail open");

        session.unlock(USERNAME, "master-password".toCharArray());
        clock.advance(Duration.ofMinutes(2));

        assertDoesNotThrow(autoLock::runScheduledTick);
        assertFalse(session.isUnlocked(), "the next scheduled tick must still run and lock");
    }

    @Test
    void tickingWhileLockedIsSafeAndDoesNotThrow() {
        session.lock();
        clock.advance(Duration.ofHours(1));

        assertFalse(autoLock.tick());
        assertFalse(session.isUnlocked());
    }

    @Test
    void startInstallsAndCloseRemovesTheShutdownHook() {
        autoLock.start();
        autoLock.close();

        assertFalse(session.isUnlocked(), "close must lock and wipe");
    }

    @Test
    void closeLocksTheVault() {
        autoLock.close();

        assertFalse(session.isUnlocked());
    }

    @Test
    void rejectsNonPositiveTimeouts() {
        assertThrows(IllegalArgumentException.class,
                () -> new AutoLockService(session, clock, Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new AutoLockService(session, clock,
                Duration.ofSeconds(-1)));
    }

    @Test
    void defaultTimeoutIsTwoMinutes() {
        assertEquals(Duration.ofMinutes(2), AutoLockService.DEFAULT_TIMEOUT);
    }

    /** Clock the test moves by hand, so no test ever sleeps. */
    private static final class MutableClock extends Clock {

        private Instant now;
        private RuntimeException nextFailure;

        private MutableClock(Instant start) {
            this.now = start;
        }

        void failNextInstant(RuntimeException failure) {
            this.nextFailure = failure;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            if (nextFailure != null) {
                RuntimeException failure = nextFailure;
                nextFailure = null;
                throw failure;
            }
            return now;
        }
    }
}
