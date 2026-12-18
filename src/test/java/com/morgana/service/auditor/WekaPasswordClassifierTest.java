package com.morgana.service.auditor;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import org.junit.jupiter.api.Test;

class WekaPasswordClassifierTest {

    @Test
    void loadsTheHashVerifiedModelFromClasspath() {
        Optional<WekaPasswordClassifier> loaded = WekaPasswordClassifier.loadFromClasspath();

        assertTrue(loaded.isPresent(),
                "the pinned, SHA-256-verified model must load and pass the deserialization allow-list");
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
