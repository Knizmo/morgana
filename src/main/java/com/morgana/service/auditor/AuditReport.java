package com.morgana.service.auditor;

import java.util.List;

/**
 * The result of auditing an unlocked vault: every entry's {@link EntryRisk}, ranked most urgent
 * first. Holds no secret material, so the dashboard (#16) may keep and display it freely.
 *
 * @param ranked entries ordered by descending risk score (ties broken by entry id)
 */
public record AuditReport(List<EntryRisk> ranked) {

    public AuditReport {
        ranked = List.copyOf(ranked);
    }

    /** @return how many audited entries fall in the given tier. */
    public long count(StrengthTier tier) {
        return ranked.stream().filter(risk -> risk.tier() == tier).count();
    }

    /** @return how many entries share a password with at least one other entry. */
    public long reusedCount() {
        return ranked.stream().filter(EntryRisk::isReused).count();
    }
}
