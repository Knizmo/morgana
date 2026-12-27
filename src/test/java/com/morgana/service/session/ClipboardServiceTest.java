package com.morgana.service.session;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.dao.DatabaseConfig;
import com.morgana.dao.MigrationRunner;
import com.morgana.service.crypto.Argon2Params;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClipboardServiceTest {

    private static final Argon2Params TEST_PARAMS = new Argon2Params(8192, 1, 1, 32);

    @TempDir
    Path tempDir;

    private DatabaseConfig database;
    private VaultSessionManager session;
    private FakeClipboard clipboard;
    private MutableClock clock;
    private ClipboardService service;

    @BeforeEach
    void setUp() throws Exception {
        database = DatabaseConfig.forFile(tempDir.resolve("clipboard.db"));
        new MigrationRunner(database.dataSource()).migrate();
        session = new VaultSessionManager(database.dataSource(), TEST_PARAMS);
        session.createVault("local-user", "master-password".toCharArray());
        clipboard = new FakeClipboard();
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        service = new ClipboardService(session, clipboard, clock, ClipboardService.DEFAULT_TIMEOUT);
    }

    @AfterEach
    void tearDown() {
        service.close();
        session.close();
        database.close();
    }

    @Test
    void copyTextClearsAfterTheTimeoutOnlyIfStillOwned() {
        service.copyText("first-secret");

        assertEquals("first-secret", clipboard.text);
        assertEquals(Duration.ofSeconds(20), service.remaining());

        clock.advance(Duration.ofSeconds(19));
        assertFalse(service.tick());
        assertEquals("first-secret", clipboard.text);
        assertEquals(Duration.ofSeconds(1), service.remaining());

        clock.advance(Duration.ofSeconds(1));
        assertTrue(service.tick());
        assertNull(clipboard.text);
        assertEquals(Duration.ZERO, service.remaining());
        assertFalse(service.tick());
    }

    @Test
    void doesNotClearWhenTheUserCopiedSomethingElse() {
        service.copyText("our-secret");
        clipboard.setText("user-copied-elsewhere");

        clock.advance(Duration.ofSeconds(20));

        assertTrue(service.tick());
        assertEquals("user-copied-elsewhere", clipboard.text,
                "the timer must not destroy unrelated clipboard content");
        assertEquals(0, clipboard.clears);
    }

    @Test
    void copyingAgainReplacesTheValueAndResetsTheTimer() {
        service.copyText("first");
        clock.advance(Duration.ofSeconds(15));
        service.copyText("second");

        clock.advance(Duration.ofSeconds(10));
        assertFalse(service.tick(), "the timer restarted with the second copy");
        assertEquals("second", clipboard.text);

        clock.advance(Duration.ofSeconds(10));
        assertTrue(service.tick());
        assertNull(clipboard.text);
    }

    @Test
    void lockingTheVaultClearsTheCopiedSecretImmediately() {
        service.copyText("secret");

        session.lock();

        assertNull(clipboard.text);
        assertEquals(Duration.ZERO, service.remaining());
        assertFalse(service.tick());
    }

    @Test
    void lockingLeavesUnrelatedClipboardContentAlone() {
        service.copyText("our-secret");
        clipboard.setText("user-copied-elsewhere");

        session.lock();

        assertEquals("user-copied-elsewhere", clipboard.text);
    }

    @Test
    void closeClearsTheClipboardAndStopsListening() {
        service.start();
        service.start(); // idempotent
        service.copyText("secret");

        service.close();

        assertNull(clipboard.text);
        // Closing again is safe; locking after close must not fail.
        service.close();
        session.lock();
        assertNull(clipboard.text);
    }

    @Test
    void copySecretDoesNotWipeTheCallersArray() {
        char[] secret = "pw-secret".toCharArray();

        service.copySecret(secret);

        assertEquals("pw-secret", clipboard.text);
        assertArrayEquals("pw-secret".toCharArray(), secret);
    }

    @Test
    void rejectsEmptyTextAndInvalidTimeouts() {
        assertThrows(IllegalArgumentException.class, () -> service.copyText(""));
        assertThrows(IllegalArgumentException.class,
                () -> new ClipboardService(session, clipboard, clock, Duration.ZERO));
        assertThrows(IllegalArgumentException.class,
                () -> new ClipboardService(session, clipboard, clock, Duration.ofSeconds(-1)));
    }

    private static final class FakeClipboard implements ClipboardAccess {

        private String text;
        private int clears;

        @Override
        public void setText(String value) {
            text = value;
        }

        @Override
        public void clearIfEquals(String expected) {
            if (expected != null && expected.equals(text)) {
                text = null;
                clears++;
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
