package com.morgana.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.session.AutoLockService;
import com.morgana.service.session.ClipboardAccess;
import com.morgana.service.session.ClipboardService;
import com.morgana.service.session.VaultSessionManager;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Auto-lock and clipboard-clear timers driven by an injectable clock, no sleeping (#21). */
class TimerSecurityTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);

    @TempDir
    Path tempDir;

    @Test
    void autoLockFiresAfterTwoIdleMinutesAndActivityResetsIt() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("autolock.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
            AutoLockService autoLock = new AutoLockService(session, clock, Duration.ofMinutes(2));

            clock.advance(Duration.ofSeconds(119));
            assertFalse(autoLock.tick());
            assertTrue(session.isUnlocked());

            clock.advance(Duration.ofSeconds(1));
            assertTrue(autoLock.tick());
            assertFalse(session.isUnlocked());
            autoLock.close();
        }
    }

    @Test
    void activityKeepsTheVaultUnlocked() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("activity.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
            AutoLockService autoLock = new AutoLockService(session, clock, Duration.ofMinutes(2));

            clock.advance(Duration.ofSeconds(90));
            autoLock.recordActivity();
            clock.advance(Duration.ofSeconds(90));
            assertFalse(autoLock.tick());
            assertTrue(session.isUnlocked());

            clock.advance(Duration.ofSeconds(30));
            assertTrue(autoLock.tick());
            assertFalse(session.isUnlocked());
            autoLock.close();
        }
    }

    @Test
    void clipboardClearsAtTwentySecondsUsingTheInjectedClock() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("clipboard.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
            FakeClipboard clipboard = new FakeClipboard();
            ClipboardService service = new ClipboardService(session, clipboard, clock,
                    ClipboardService.DEFAULT_TIMEOUT);

            service.copyText("copied-secret");
            clock.advance(Duration.ofSeconds(19));
            assertFalse(service.tick());
            assertEquals("copied-secret", clipboard.text);

            clock.advance(Duration.ofSeconds(1));
            assertTrue(service.tick());
            assertNull(clipboard.text);
            assertEquals(Duration.ZERO, service.remaining());
            service.close();
        }
    }

    @Test
    void clipboardTimerLeavesAValueTheUserCopiedLaterAlone() throws Exception {
        try (DatabaseConfig database = DatabaseConfig.forFile(tempDir.resolve("clipboard2.db"))) {
            new MigrationRunner(database.dataSource()).migrate();
            VaultSessionManager session = new VaultSessionManager(database.dataSource(),
                    TEST_PARAMS);
            session.createVault("alice", "master-password".toCharArray());
            MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
            FakeClipboard clipboard = new FakeClipboard();
            ClipboardService service = new ClipboardService(session, clipboard, clock,
                    ClipboardService.DEFAULT_TIMEOUT);

            service.copyText("our-secret");
            clipboard.setText("something-else");
            clock.advance(Duration.ofSeconds(20));

            assertTrue(service.tick());
            assertEquals("something-else", clipboard.text);
            service.close();
        }
    }

    private static final class FakeClipboard implements ClipboardAccess {

        private String text;

        @Override
        public void setText(String value) {
            text = value;
        }

        @Override
        public void clearIfEquals(String expected) {
            if (expected.equals(text)) {
                text = null;
            }
        }
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        private MutableClock(Instant start) {
            this.now = start;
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
            return now;
        }
    }
}