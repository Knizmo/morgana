package com.morgana.service.auditor;

import com.morgana.model.Category;

/**
 * One entry's audit result: its strength tier, how often its password is reused across the vault,
 * its password age, and the combined risk score used to rank remediation.
 *
 * <p>Carries no secret material — no password, no feature values — so it is safe to hold, display
 * and (unlike the entries themselves) keep after the vault locks.
 *
 * @param entryId the audited {@code vault_entries} row
 * @param serviceName decrypted service name, for display
 * @param category entry type
 * @param tier model classification
 * @param reuseCount how many unlocked entries share this exact password (1 = unique)
 * @param passwordAgeDays days since the password last changed
 * @param riskScore higher = more urgent; see {@link SecurityAuditorService}
 */
public record EntryRisk(
        long entryId,
        String serviceName,
        Category category,
        StrengthTier tier,
        int reuseCount,
        long passwordAgeDays,
        double riskScore) {

    /** Passwords unchanged for longer than this count as old. */
    static final long OLD_AFTER_DAYS = 365;

    /** @return true if this password is shared by more than one entry. */
    public boolean isReused() {
        return reuseCount > 1;
    }

    /** @return true if the password has not been changed for more than a year. */
    public boolean isOld() {
        return passwordAgeDays > OLD_AFTER_DAYS;
    }

    /** @return true if the tier alone is a reason to change this password. */
    public boolean isWeak() {
        return tier == StrengthTier.CRITICAL || tier == StrengthTier.WEAK;
    }

    /** @return true if the user should act on this entry: weak, reused or old. */
    public boolean needsAttention() {
        return isWeak() || isReused() || isOld();
    }

    /** This entry's share of the vault health score, 0 (worst) to 100. */
    double healthPoints() {
        double points = switch (tier) {
            case CRITICAL -> 0;
            case WEAK -> 30;
            case MODERATE -> 70;
            case STRONG -> 100;
        };
        if (isReused()) {
            points *= 0.5; // one leaked site exposes every other site with this password
        }
        if (isOld()) {
            points *= 0.9;
        }
        return points;
    }
}
