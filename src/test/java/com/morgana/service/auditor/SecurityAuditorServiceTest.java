package com.morgana.service.auditor;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.Test;

class SecurityAuditorServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    /** Tier by password length, so a fixture can choose its tier deterministically. */
    private static final PasswordClassifier BY_LENGTH = features ->
            features.length() <= 4 ? StrengthTier.CRITICAL
            : features.length() <= 8 ? StrengthTier.WEAK
            : features.length() <= 12 ? StrengthTier.MODERATE
            : StrengthTier.STRONG;

    private static final PasswordClassifier ALWAYS_STRONG = features -> StrengthTier.STRONG;

    private DecryptedEntry entry(long id, String service, String password, Category category, long ageDays) {
        Instant changed = NOW.minus(Duration.ofDays(ageDays));
        return new DecryptedEntry(id, service, "user", password.toCharArray(), null, category, changed, changed);
    }

    private SecurityAuditorService service(PasswordClassifier classifier) {
        return new SecurityAuditorService(classifier, clock);
    }

    @Test
    void countsReuseByContentAcrossEntries() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "A", "shared-pass", Category.LOGIN, 0),
                entry(2, "B", "shared-pass", Category.LOGIN, 0),  // same content, different array
                entry(3, "C", "unique-pass", Category.LOGIN, 0));

        AuditReport report = service(ALWAYS_STRONG).audit(entries);

        assertEquals(2, report.reusedCount(), "two entries share a password");
        for (EntryRisk risk : report.ranked()) {
            int expected = risk.serviceName().equals("C") ? 1 : 2;
            assertEquals(expected, risk.reuseCount(), "entry " + risk.serviceName());
            assertEquals(risk.serviceName().equals("C") ? false : true, risk.isReused());
        }
    }

    @Test
    void entriesWithoutAPasswordAreSkipped() {
        AuditReport report = service(BY_LENGTH).audit(List.of(
                entry(1, "Note A", "", Category.NOTE, 0),
                entry(2, "Note B", "", Category.NOTE, 0),
                entry(3, "Mail", "cccccccccccccccc", Category.LOGIN, 0)));

        assertEquals(1, report.ranked().size());
        assertEquals(0, report.reusedCount());
    }

    @Test
    void healthScoreAveragesTiersAndPenalisesReuseAndAge() {
        assertEquals(100, service(BY_LENGTH).audit(List.of()).healthScore());
        assertEquals(50, service(BY_LENGTH).audit(List.of(
                entry(1, "svc", "cccccccccccccccc", Category.LOGIN, 0),        // STRONG 100
                entry(2, "svc", "aaaa", Category.LOGIN, 0))).healthScore());   // CRITICAL 0
        assertEquals(50, service(ALWAYS_STRONG).audit(List.of(
                entry(1, "svc", "same", Category.LOGIN, 0),
                entry(2, "svc", "same", Category.LOGIN, 0))).healthScore());   // reused: halved
        assertEquals(90, service(ALWAYS_STRONG).audit(List.of(
                entry(1, "svc", "unique", Category.LOGIN, 366))).healthScore()); // old: -10%
    }

    @Test
    void onlyWeakReusedOrOldEntriesNeedAttention() {
        List<EntryRisk> queue = service(BY_LENGTH).audit(List.of(
                entry(1, "strong", "cccccccccccccccc", Category.LOGIN, 365),
                entry(2, "moderate", "dddddddddddd", Category.LOGIN, 0),
                entry(3, "old", "eeeeeeeeeeeeeeee", Category.LOGIN, 366),
                entry(4, "weak", "bbbbbbbb", Category.LOGIN, 0),
                entry(5, "critical", "aaaa", Category.LOGIN, 0))).needingAttention();

        assertEquals(List.of("critical", "weak", "old"),
                queue.stream().map(EntryRisk::serviceName).toList());
    }

    @Test
    void ranksMoreUrgentTiersFirst() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "svc", "cccccccccccccccc", Category.LOGIN, 0), // 16 -> STRONG
                entry(2, "svc", "aaaa", Category.LOGIN, 0),             // 4  -> CRITICAL
                entry(3, "svc", "bbbbbbbb", Category.LOGIN, 0));        // 8  -> WEAK

        List<EntryRisk> ranked = service(BY_LENGTH).audit(entries).ranked();

        assertEquals(StrengthTier.CRITICAL, ranked.get(0).tier());
        assertEquals(StrengthTier.WEAK, ranked.get(1).tier());
        assertEquals(StrengthTier.STRONG, ranked.get(2).tier());
    }

    @Test
    void reusedPasswordOutranksUniqueAtSameTier() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "svc", "reused-one", Category.LOGIN, 0),
                entry(2, "svc", "reused-one", Category.LOGIN, 0),
                entry(3, "svc", "only-once-here", Category.LOGIN, 0));

        List<EntryRisk> ranked = service(ALWAYS_STRONG).audit(entries).ranked();

        assertTrue(ranked.get(0).isReused(), "a reused password should rank above a unique one");
        assertEquals(1, ranked.get(2).reuseCount());
    }

    @Test
    void olderPasswordOutranksNewerAtSameTier() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "svc", "fresh-secret", Category.LOGIN, 0),
                entry(2, "svc", "stale-secret", Category.LOGIN, 400));

        List<EntryRisk> ranked = service(ALWAYS_STRONG).audit(entries).ranked();

        assertEquals(2, ranked.get(0).entryId(), "the 400-day-old password should rank first");
        assertEquals(400, ranked.get(0).passwordAgeDays());
        assertEquals(0, ranked.get(1).passwordAgeDays());
    }

    @Test
    void sensitiveServiceOutranksTrivialOneAtSameTier() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "Netflix", "same-length-x", Category.LOGIN, 0),
                entry(2, "Chase Bank", "same-length-y", Category.LOGIN, 0));

        List<EntryRisk> ranked = service(ALWAYS_STRONG).audit(entries).ranked();

        assertEquals("Chase Bank", ranked.get(0).serviceName(), "banking should outrank entertainment");
    }

    @Test
    void readsPasswordArraysWithoutModifyingThem() {
        DecryptedEntry e = entry(1, "svc", "Summer2024!", Category.LOGIN, 10);
        char[] before = e.password().clone();

        service(BY_LENGTH).audit(List.of(e));

        assertArrayEquals(before, e.password(), "the auditor must never wipe or change the live cache");
    }

    @Test
    void countsPerTierAndHandlesEmptyVault() {
        assertEquals(0, service(BY_LENGTH).audit(List.of()).ranked().size());

        List<DecryptedEntry> entries = List.of(
                entry(1, "svc", "aaaa", Category.LOGIN, 0),        // CRITICAL
                entry(2, "svc", "bbbb", Category.LOGIN, 0),        // CRITICAL
                entry(3, "svc", "cccccccccccccccc", Category.LOGIN, 0)); // STRONG
        AuditReport report = service(BY_LENGTH).audit(entries);

        assertEquals(2, report.count(StrengthTier.CRITICAL));
        assertEquals(1, report.count(StrengthTier.STRONG));
        assertEquals(0, report.count(StrengthTier.WEAK));
    }

    @Test
    void cardElevatesSensitivityRegardlessOfName() {
        List<DecryptedEntry> entries = List.of(
                entry(1, "Some Shop", "aaaaaaaaaaaa", Category.CARD, 0),
                entry(2, "Some Shop", "aaaaaaaaaaaa", Category.LOGIN, 0));

        List<EntryRisk> ranked = service(ALWAYS_STRONG).audit(entries).ranked();

        // Same (reused) password, same name; the CARD entry must score at least as high.
        assertEquals(Category.CARD, ranked.get(0).category());
    }
}
