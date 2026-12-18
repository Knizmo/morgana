package com.morgana.service.auditor;

/**
 * Password-strength tiers produced by the auditor, from most to least urgent.
 *
 * <p>The declaration order is significant: it matches the order of the class values the model
 * was trained on (docs/AI_EVALUATION.md), so a Weka class index maps to {@code values()[index]}.
 */
public enum StrengthTier {
    CRITICAL,
    WEAK,
    MODERATE,
    STRONG
}
