package com.morgana.service.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.morgana.service.session.PasswordGenerator.Options;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

class PasswordGeneratorTest {

    private final PasswordGenerator generator = new PasswordGenerator();

    @Test
    void generatesRequestedLengthWithEverySelectedClass() {
        for (int round = 0; round < 200; round++) {
            char[] password = generator.generate(12, true, true, true, true);

            assertEquals(12, password.length);
            assertTrue(containsLower(password), "missing lowercase: " + new String(password));
            assertTrue(containsUpper(password), "missing uppercase");
            assertTrue(containsDigit(password), "missing digit");
            assertTrue(containsSymbol(password), "missing symbol");
        }
    }

    @Test
    void coversAllClassesEvenAtMinimumLength() {
        for (int round = 0; round < 100; round++) {
            char[] password = generator.generate(new Options(4, true, true, true, true));
            assertEquals(4, password.length);
            assertTrue(containsLower(password));
            assertTrue(containsUpper(password));
            assertTrue(containsDigit(password));
            assertTrue(containsSymbol(password));
        }
    }

    @Test
    void respectsDisabledCharacterClasses() {
        for (int round = 0; round < 100; round++) {
            char[] lowercaseOnly = generator.generate(16, true, false, false, false);
            for (char c : lowercaseOnly) {
                assertTrue(c >= 'a' && c <= 'z');
            }
            char[] digitsOnly = generator.generate(16, false, false, true, false);
            for (char c : digitsOnly) {
                assertTrue(c >= '0' && c <= '9');
            }
            char[] lettersAndDigits = generator.generate(16, true, true, true, false);
            for (char c : lettersAndDigits) {
                assertTrue(Character.isLetterOrDigit(c) && c < 128);
            }
        }
        char[] defaults = generator.generate();
        assertEquals(PasswordGenerator.DEFAULT_LENGTH, defaults.length);
    }

    @Test
    void characterDistributionIsReasonablyUniform() {
        int samples = 52_000; // expected 2,000 per letter; bounds are >11 standard deviations out
        int[] counts = new int[26];
        for (int i = 0; i < samples; i++) {
            char[] one = generator.generate(1, true, false, false, false);
            counts[one[0] - 'a']++;
        }
        for (int i = 0; i < counts.length; i++) {
            int count = counts[i];
            assertTrue(count > 1500 && count < 2500,
                    "letter " + (char) ('a' + i) + " appeared " + count + " times");
        }
    }

    @Test
    void rejectionSamplingRejectsOutOfRangeValues() {
        SecureRandom scripted = new SecureRandom() {
            private final int[] values = {3, 1, 7, 2};
            private int next;

            @Override
            public int nextInt() {
                return values[next++];
            }
        };
        PasswordGenerator scriptedGenerator = new PasswordGenerator(scripted);

        // bound 3 -> mask 3; 3 is rejected, 1 is accepted; then bound 3 again: 7 masked to 3 is
        // rejected and 2 is accepted.
        assertEquals(1, scriptedGenerator.nextIndex(3));
        assertEquals(2, scriptedGenerator.nextIndex(3));
        assertThrows(IllegalArgumentException.class, () -> scriptedGenerator.nextIndex(0));
    }

    @Test
    void passphraseModeJoinsRandomWordsWithTheSeparator() {
        char[] passphrase = generator.generatePassphrase(8, '-');
        String text = new String(passphrase);
        String[] parts = text.split("-", -1);

        assertEquals(8, parts.length);
        for (String part : parts) {
            assertTrue(part.matches("[a-z]{3,10}"), "unexpected word: " + part);
        }
        assertTrue(generator.generatePassphrase(6, '.').length > 6);
        assertThrows(IllegalArgumentException.class, () -> generator.generatePassphrase(5));
        assertTrue(new String(generator.generatePassphrase()).split("-", -1).length
                == PasswordGenerator.DEFAULT_PASSPHRASE_WORDS);
        assertTrue(PasswordGenerator.wordCount() >= 256);
    }

    @Test
    void rejectsInvalidOptions() {
        assertThrows(IllegalArgumentException.class,
                () -> new Options(0, true, true, true, true));
        assertThrows(IllegalArgumentException.class,
                () -> new Options(8, false, false, false, false));
        assertThrows(IllegalArgumentException.class,
                () -> new Options(3, true, true, true, true));
        assertThrows(IllegalArgumentException.class, () -> generator.generatePassphrase(0));
    }

    private static boolean containsLower(char[] value) {
        for (char c : value) {
            if (c >= 'a' && c <= 'z') {
                return true;
            }
        }
        return false;
    }

    private static boolean containsUpper(char[] value) {
        for (char c : value) {
            if (c >= 'A' && c <= 'Z') {
                return true;
            }
        }
        return false;
    }

    private static boolean containsDigit(char[] value) {
        for (char c : value) {
            if (c >= '0' && c <= '9') {
                return true;
            }
        }
        return false;
    }

    private static boolean containsSymbol(char[] value) {
        for (char c : value) {
            if (PasswordGenerator.SYMBOLS.indexOf(c) >= 0) {
                return true;
            }
        }
        return false;
    }
}
