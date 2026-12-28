package com.morgana.service.auditor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumSet;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class WekaPasswordClassifierTest {

    @Test
    void loadsTheHashVerifiedModelFromClasspath() {
        Optional<WekaPasswordClassifier> loaded = WekaPasswordClassifier.loadFromClasspath();

        assertTrue(loaded.isPresent(),
                "the pinned, SHA-256-verified model must load and pass the deserialization allow-list");
    }

    @Test
    void safetyRuleOnlyLowersStrongPasswordsThatAreEasyToGuess() {
        FeatureExtractor extractor = new FeatureExtractor();
        double easy = extractor.extract("Summer2024!".toCharArray()).zxcvbnLog10();
        double hard = extractor.extract("vT9#qLm2!xRz7&Kp".toCharArray()).zxcvbnLog10();

        assertEquals(StrengthTier.WEAK, WekaPasswordClassifier.withSafetyRule(StrengthTier.STRONG, easy));
        assertEquals(StrengthTier.CRITICAL, WekaPasswordClassifier.withSafetyRule(StrengthTier.CRITICAL, easy));
        assertEquals(StrengthTier.STRONG, WekaPasswordClassifier.withSafetyRule(StrengthTier.STRONG, hard));
    }

    /** Common shapes of guessable passwords; the first model (#8) called the first six STRONG. */
    @ParameterizedTest
    @ValueSource(strings = {"Summer2024!", "Kamal2005", "Welcome@123", "Qwertyuiop123!",
            "Manchester1999", "michael1987!", "ladylynn", "Password1!", "football99"})
    void guessablePasswordsAreReported(String password) {
        assertTrue(EnumSet.of(StrengthTier.CRITICAL, StrengthTier.WEAK).contains(classify(password)),
                password + " must be reported");
    }

    @ParameterizedTest
    @ValueSource(strings = {"vT9#qLm2!xRz7&Kp", "mango-Copper-81-lantern",
            "correct horse battery staple", "k7Rw2pXq9ZtB"})
    void goodPasswordsStayStrong(String password) {
        assertEquals(StrengthTier.STRONG, classify(password));
    }

    private static StrengthTier classify(String password) {
        return WekaPasswordClassifier.loadFromClasspath().orElseThrow()
                .classify(new FeatureExtractor().extract(password.toCharArray()));
    }

    @Test
    void classifiesPasswordsSensibly() {
        WekaPasswordClassifier classifier = WekaPasswordClassifier.loadFromClasspath().orElseThrow();
        FeatureExtractor extractor = new FeatureExtractor();

        StrengthTier common = classifier.classify(extractor.extract("password".toCharArray()));
        assertNotNull(common);
        assertNotEquals(StrengthTier.STRONG, common, "a top breached password must not read as STRONG");

        StrengthTier generated = classifier.classify(extractor.extract("x9#Kq2!mLp7&aZ".toCharArray()));
        assertNotNull(generated);
    }
}
