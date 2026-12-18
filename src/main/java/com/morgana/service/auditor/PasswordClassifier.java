package com.morgana.service.auditor;

/**
 * Assigns a {@link StrengthTier} to a password's {@link PasswordFeatures}.
 *
 * <p>An interface so the {@link SecurityAuditorService} depends on the classification, not on
 * Weka: production uses {@link WekaPasswordClassifier}, while tests inject a simple rule-based
 * stub and never load the real model.
 */
@FunctionalInterface
public interface PasswordClassifier {

    StrengthTier classify(PasswordFeatures features);
}
