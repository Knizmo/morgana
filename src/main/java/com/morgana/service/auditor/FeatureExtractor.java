package com.morgana.service.auditor;

import com.nulabinc.zxcvbn.Strength;
import com.nulabinc.zxcvbn.Zxcvbn;
import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.Objects;

/**
 * Turns a password into the numeric features used by the AI model.
 *
 * <p>The same class is used by training (#8) and by runtime scoring (#11), so both
 * always compute features the same way.
 *
 * <p>Security: the password is read as a {@code char[]} and never stored in a field,
 * never modified, and never converted to a {@code String}. Temporary copies are wiped
 * before returning.
 */
public final class FeatureExtractor {

    static final int LOWERCASE = 0;
    static final int UPPERCASE = 1;
    static final int DIGIT = 2;
    static final int SYMBOL = 3;
    /** Created once: loading zxcvbn's dictionaries is expensive. Holds no password. */
    private final Zxcvbn zxcvbn = new Zxcvbn();

    /**
     * Computes the model features of one password.
     *
     * @param password the password; read only, the caller keeps ownership
     * @return the features (numbers only, the password is not included)
     */
    public PasswordFeatures extract(char[] password) {
        Objects.requireNonNull(password, "password");

        int[] classCounts = new int[4];
        int transitions = 0;
        int previousClass = -1;
        for (char c : password) {
            int currentClass = classOf(c);
            classCounts[currentClass]++;
            if (previousClass != -1 && currentClass != previousClass) {
                transitions++;
            }
            previousClass = currentClass;
        }

        int classCount = 0;
        for (int count : classCounts) {
            if (count > 0) {
                classCount++;
            }
        }

        double entropy = shannonEntropy(password);
        double zxcvbnLog10 = estimateGuessesLog10(password);
        return new PasswordFeatures(
                password.length,
                classCounts[LOWERCASE],
                classCounts[UPPERCASE],
                classCounts[DIGIT],
                classCounts[SYMBOL],
                classCount,
                transitions,
                entropy,
                zxcvbnLog10);
    }

    /** @return the class of one character: LOWERCASE, UPPERCASE, DIGIT or SYMBOL */
    static int classOf(char c) {
        if (Character.isLowerCase(c)) {
            return LOWERCASE;
        }
        if (Character.isUpperCase(c)) {
            return UPPERCASE;
        }
        if (Character.isDigit(c)) {
            return DIGIT;
        }
        return SYMBOL;
    }

    /**
     * zxcvbn's estimate of how many guesses an attacker needs, as log10.
     *
     * <p>zxcvbn gets its own copy of the password: {@code Strength.wipe()} also overwrites
     * the text it was given, so passing a view of the caller's array would wipe the
     * caller's password (the vault's live cache in #11). The copy is wiped afterwards.
     */
    double estimateGuessesLog10(char[] password) {
        char[] copy = password.clone();
        Strength strength = null;
        try {
            strength = zxcvbn.measure(CharBuffer.wrap(copy));
            return strength.getGuessesLog10();
        } finally {
            if (strength != null) {
                strength.wipe();
            }
            Arrays.fill(copy, '\0');
        }
    }

    /**
     * Shannon entropy in bits per character: {@code -sum(p * log2(p))} over the distinct
     * characters. Counts on a sorted copy (no boxed {@code Character} objects), then wipes it.
     */
    static double shannonEntropy(char[] password) {
        int length = password.length;
        if (length == 0) {
            return 0.0;
        }
        char[] sorted = password.clone();
        try {
            Arrays.sort(sorted);
            double entropy = 0.0;
            int runLength = 1;
            for (int i = 1; i <= length; i++) {
                if (i < length && sorted[i] == sorted[i - 1]) {
                    runLength++;
                } else {
                    double p = (double) runLength / length;
                    entropy -= p * (Math.log(p) / Math.log(2));
                    runLength = 1;
                }
            }
            return entropy;
        } finally {
            Arrays.fill(sorted, '\0');
        }
    }

    /**
     * How similar the password is to another value (username or service name), from
     * 0.0 (nothing in common) to 1.0 (identical), ignoring upper/lower case.
     *
     * <p>Not a model feature (the training data has no usernames): the auditor (#11)
     * uses it as a penalty.
     *
     * @param password the password; read only
     * @param other    the username or service name; {@code null} or empty gives 0.0
     */
    public static double similarity(char[] password, String other) {
        Objects.requireNonNull(password, "password");
        if (other == null || other.isEmpty() || password.length == 0) {
            return 0.0;
        }
        int distance = levenshtein(password, other);
        int longest = Math.max(password.length, other.length());
        return 1.0 - (double) distance / longest;
    }

    /**
     * Levenshtein distance, case-insensitive: the minimum number of single-character
     * insertions, deletions or replacements that turn {@code a} into {@code b}.
     * Uses two rows of distances, never copies of the characters.
     */
    static int levenshtein(char[] a, String b) {
        int[] previous = new int[b.length() + 1];
        int[] current = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            previous[j] = j;
        }
        for (int i = 1; i <= a.length; i++) {
            current[0] = i;
            char fromA = Character.toLowerCase(a[i - 1]);
            for (int j = 1; j <= b.length(); j++) {
                char fromB = Character.toLowerCase(b.charAt(j - 1));
                int replaceCost = (fromA == fromB) ? 0 : 1;
                current[j] = Math.min(
                        Math.min(current[j - 1] + 1, previous[j] + 1),
                        previous[j - 1] + replaceCost);
            }
            int[] swap = previous;
            previous = current;
            current = swap;
        }
        return previous[b.length()];
    }

}
