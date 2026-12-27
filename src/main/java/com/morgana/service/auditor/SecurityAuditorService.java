package com.morgana.service.auditor;

import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Scores every unlocked entry and produces a ranked remediation list.
 *
 * <p>Consumes only {@link DecryptedEntry} records from the session layer — it never touches a DAO,
 * the crypto service or key material. The password arrays it receives are the session's live cache,
 * so it only ever <b>reads</b> them: it never modifies or wipes them, and it never copies a password
 * into a {@code String}. Reuse detection groups entries by password content using a key that holds
 * the array by reference and is dropped when the audit returns. Nothing here is logged, so no
 * password or feature value can leak into a log (OWASP A09).
 *
 * <p>Risk score: {@code (tierBase + ageBonus) * reuseMultiplier * sensitivity}, where
 * tierBase is 100/60/30/10 for CRITICAL/WEAK/MODERATE/STRONG, ageBonus rises with the password's
 * age (capped), reuseMultiplier grows with how many entries share the password, and sensitivity
 * comes from {@link ServiceSensitivity}. Every term is transparent and unit-tested.
 */
public final class SecurityAuditorService {

    private static final double REUSE_STEP = 0.5;     // each extra copy adds 50% to the score
    private static final double AGE_BONUS_CAP = 24.0; // months; ~2 years of ageing then flat

    private final PasswordClassifier classifier;
    private final FeatureExtractor extractor;
    private final Clock clock;

    public SecurityAuditorService(PasswordClassifier classifier) {
        this(classifier, Clock.systemUTC());
    }

    /** Package-visible for tests that need a fixed clock for password-age assertions. */
    SecurityAuditorService(PasswordClassifier classifier, Clock clock) {
        this.classifier = Objects.requireNonNull(classifier, "classifier");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.extractor = new FeatureExtractor();
    }

    /**
     * Audits the given unlocked entries and returns their risks ranked most urgent first. Entries
     * without a password (a secure note, for example) are skipped: there is nothing to score, and
     * two empty passwords are not a reused one.
     *
     * @param allEntries the session's decrypted entries; their password arrays are read only
     */
    public AuditReport audit(List<DecryptedEntry> allEntries) {
        List<DecryptedEntry> entries = allEntries.stream()
                .filter(entry -> entry.password().length > 0)
                .toList();
        Map<PasswordKey, Integer> reuseCounts = countPasswords(entries);
        Instant now = clock.instant();

        List<EntryRisk> risks = new ArrayList<>(entries.size());
        for (DecryptedEntry entry : entries) {
            PasswordFeatures features = extractor.extract(entry.password()); // reads, never wipes
            StrengthTier tier = classifier.classify(features);
            int reuseCount = reuseCounts.get(new PasswordKey(entry.password()));
            long ageDays = Math.max(0, Duration.between(entry.passwordChangedAt(), now).toDays());
            double score = riskScore(tier, reuseCount, ageDays, entry.serviceName(), entry.category());
            risks.add(new EntryRisk(entry.entryId(), entry.serviceName(), entry.category(),
                    tier, reuseCount, ageDays, score));
        }

        risks.sort(Comparator.comparingDouble(EntryRisk::riskScore).reversed()
                .thenComparingLong(EntryRisk::entryId));
        return new AuditReport(risks);
    }

    private static Map<PasswordKey, Integer> countPasswords(List<DecryptedEntry> entries) {
        Map<PasswordKey, Integer> counts = new HashMap<>();
        for (DecryptedEntry entry : entries) {
            counts.merge(new PasswordKey(entry.password()), 1, Integer::sum);
        }
        return counts;
    }

    private static double riskScore(StrengthTier tier, int reuseCount, long ageDays,
            String serviceName, Category category) {
        double tierBase = switch (tier) {
            case CRITICAL -> 100.0;
            case WEAK -> 60.0;
            case MODERATE -> 30.0;
            case STRONG -> 10.0;
        };
        double ageBonus = Math.min(ageDays / 30.0, AGE_BONUS_CAP);
        double reuseMultiplier = 1.0 + REUSE_STEP * (reuseCount - 1);
        double sensitivity = ServiceSensitivity.multiplier(serviceName, category);
        return (tierBase + ageBonus) * reuseMultiplier * sensitivity;
    }

    /**
     * Groups entries by password content without copying the secret: it wraps the caller-owned
     * array by reference, so no {@code String} or clone of a password is ever created, and the
     * key becomes unreachable when the audit returns.
     */
    private static final class PasswordKey {

        private final char[] value;

        private PasswordKey(char[] value) {
            this.value = value;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof PasswordKey key && Arrays.equals(value, key.value);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(value);
        }
    }
}
