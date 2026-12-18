package com.morgana.service.auditor;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import org.junit.jupiter.api.Test;

class FeatureExtractorTest {

    private static final double DELTA = 1e-9;

    private final FeatureExtractor extractor = new FeatureExtractor();

    @Test
    void countsClassesAndTransitions() {
        PasswordFeatures f = extractor.extract("Summer2024!".toCharArray());

        assertEquals(11, f.length());
        assertEquals(5, f.lowercase());
        assertEquals(1, f.uppercase());
        assertEquals(4, f.digits());
        assertEquals(1, f.symbols());
        assertEquals(4, f.classCount());
        assertEquals(3, f.classTransitions()); // S|ummer|2024|!
    }

    @Test
    void spacesAndPunctuationCountAsSymbols() {
        PasswordFeatures f = extractor.extract("a b!".toCharArray());

        assertEquals(2, f.lowercase());
        assertEquals(2, f.symbols());
        assertEquals(3, f.classTransitions()); // a| |b|!
    }

    @Test
    void shannonEntropyKnownValues() {
        assertEquals(0.0, FeatureExtractor.shannonEntropy("aaaa".toCharArray()), DELTA);
        assertEquals(1.0, FeatureExtractor.shannonEntropy("aabb".toCharArray()), DELTA);
        assertEquals(2.0, FeatureExtractor.shannonEntropy("abcd".toCharArray()), DELTA);
        assertEquals(0.0, FeatureExtractor.shannonEntropy(new char[0]), DELTA);
    }

    @Test
    void emptyPasswordGivesAllZeros() {
        PasswordFeatures f = extractor.extract(new char[0]);

        assertEquals(0, f.length());
        assertEquals(0, f.classCount());
        assertEquals(0, f.classTransitions());
        assertEquals(0.0, f.shannonEntropy(), DELTA);
        assertEquals(0.0, f.zxcvbnLog10(), DELTA);
    }

    @Test
    void zxcvbnRanksDictionaryWordsFarBelowRandomPasswords() {
        double dictionaryWord = extractor.extract("password".toCharArray()).zxcvbnLog10();
        double keyboardWalk = extractor.extract("qwertyuiop".toCharArray()).zxcvbnLog10();
        double random = extractor.extract("x9#Kq2!mLp7&".toCharArray()).zxcvbnLog10();

        assertTrue(dictionaryWord < 1.0, "top dictionary word: " + dictionaryWord);
        assertTrue(keyboardWalk < 3.0, "keyboard walk: " + keyboardWalk);
        assertTrue(random > 10.0, "random 12 characters: " + random);
    }

    @Test
    void entropyAloneIsFooledButZxcvbnIsNot() {
        // Why the model needs several features: a keyboard walk has high entropy.
        PasswordFeatures walk = extractor.extract("qwertyuiop".toCharArray());
        PasswordFeatures summer = extractor.extract("Summer2024!".toCharArray());

        assertTrue(walk.shannonEntropy() > summer.shannonEntropy());
        assertTrue(walk.zxcvbnLog10() < summer.zxcvbnLog10());
    }

    @Test
    void levenshteinKnownValues() {
        assertEquals(0, FeatureExtractor.levenshtein("same".toCharArray(), "same"));
        assertEquals(1, FeatureExtractor.levenshtein("cat".toCharArray(), "cut"));
        assertEquals(3, FeatureExtractor.levenshtein("kitten".toCharArray(), "sitting"));
        assertEquals(3, FeatureExtractor.levenshtein("abc".toCharArray(), ""));
    }

    @Test
    void similarityKnownValues() {
        assertEquals(0.625, FeatureExtractor.similarity("gmail123".toCharArray(), "Gmail"), DELTA);
        assertEquals(1.0, FeatureExtractor.similarity("same".toCharArray(), "SAME"), DELTA);
        assertEquals(1.0 - 3.0 / 7.0, FeatureExtractor.similarity("kitten".toCharArray(), "sitting"), DELTA);
    }

    @Test
    void similarityWithNothingToCompareIsZero() {
        assertEquals(0.0, FeatureExtractor.similarity("abc".toCharArray(), null), DELTA);
        assertEquals(0.0, FeatureExtractor.similarity("abc".toCharArray(), ""), DELTA);
        assertEquals(0.0, FeatureExtractor.similarity(new char[0], "Gmail"), DELTA);
    }

    @Test
    void callerPasswordIsNeverModified() {
        char[] password = "Summer2024!".toCharArray();
        char[] before = password.clone();

        extractor.extract(password);
        FeatureExtractor.similarity(password, "summer");

        assertArrayEquals(before, password);
    }

    @Test
    void extractorKeepsNoPasswordInFields() {
        for (Field field : FeatureExtractor.class.getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            assertFalse(field.getType() == char[].class || field.getType() == String.class,
                    "FeatureExtractor must not store passwords, found field: " + field.getName());
        }
    }

    @Test
    void nullPasswordIsRejected() {
        assertThrows(NullPointerException.class, () -> extractor.extract(null));
        assertThrows(NullPointerException.class, () -> FeatureExtractor.similarity(null, "x"));
    }

    @Test
    void modelVectorFollowsTheNamedOrder() {
        PasswordFeatures f = extractor.extract("Summer2024!".toCharArray());
        double[] vector = f.toModelVector();

        assertEquals(PasswordFeatures.MODEL_FEATURE_NAMES.size(), vector.length);
        assertEquals(f.length(), vector[PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("length")], DELTA);
        assertEquals(f.digits(), vector[PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("digits")], DELTA);
        assertEquals(f.zxcvbnLog10(), vector[PasswordFeatures.MODEL_FEATURE_NAMES.indexOf("zxcvbnLog10")], DELTA);
    }

    @Test
    void inconsistentFeaturesAreRejected() {
        // Class counts (1 + 0 + 0 + 0) do not add up to the length (5).
        assertThrows(IllegalArgumentException.class,
                () -> new PasswordFeatures(5, 1, 0, 0, 0, 1, 0, 0.0, 0.0));
    }
}
