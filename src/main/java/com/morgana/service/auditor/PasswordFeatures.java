package com.morgana.service.auditor;

import java.util.List;

/**
 * Numeric description of one password, used as the input of the AI model.
 *
 * <p>Contains only numbers, never the password itself, so it is safe to keep
 * after the password has been wiped. Training (#8) and runtime scoring (#11)
 * both build it with {@link FeatureExtractor}, so they always agree.
 *
 * @param length           number of characters ({@code char}s)
 * @param lowercase        number of lowercase letters
 * @param uppercase        number of uppercase letters
 * @param digits           number of digits
 * @param symbols          number of other characters (punctuation, spaces, ...)
 * @param classCount       how many of the 4 classes are used (0 to 4)
 * @param classTransitions how often the class changes between neighbouring characters
 * @param shannonEntropy   unpredictability of the characters, in bits per character
 * @param zxcvbnLog10      log10 of zxcvbn's estimated number of guesses
 * @param longestSequence  length of the longest keyboard, alphabet or repeat run ({@code qwerty})
 * @param ngramLog10       how unusual the character sequence is, from {@link NgramModel}
 */
public record PasswordFeatures(
        int length,
        int lowercase,
        int uppercase,
        int digits,
        int symbols,
        int classCount,
        int classTransitions,
        double shannonEntropy,
        double zxcvbnLog10,
        int longestSequence,
        double ngramLog10) {

    /**
     * Names of the model features, in the exact order of {@link #toModelVector()}.
     * Training uses these names for the Weka attributes; the order must never change
     * without retraining the model.
     */
    public static final List<String> MODEL_FEATURE_NAMES = List.of(
            "length",
            "lowercase",
            "uppercase",
            "digits",
            "symbols",
            "classCount",
            "classTransitions",
            "shannonEntropy",
            "zxcvbnLog10",
            "longestSequence",
            "ngramLog10",
            "ngramPerCharacter");

    /** Checks that the numbers are consistent, to catch bugs in the extractor early. */
    public PasswordFeatures {
        if (length < 0 || lowercase < 0 || uppercase < 0 || digits < 0 || symbols < 0) {
            throw new IllegalArgumentException("Counts must not be negative");
        }
        if (lowercase + uppercase + digits + symbols != length) {
            throw new IllegalArgumentException("Character class counts must add up to the length");
        }
        if (classCount < 0 || classCount > 4) {
            throw new IllegalArgumentException("classCount must be between 0 and 4");
        }
    }

    /** @return the model features as numbers, in the order of {@link #MODEL_FEATURE_NAMES} */
    public double[] toModelVector() {
        return new double[] {
            length, lowercase, uppercase, digits, symbols,
            classCount, classTransitions, shannonEntropy, zxcvbnLog10,
            longestSequence, ngramLog10, ngramLog10 / (length + 1)
        };
    }
}
