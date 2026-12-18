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

    /** @return true if this password is shared by more than one entry. */
    public boolean isReused() {
        return reuseCount > 1;
    }
}
