package com.morgana.ui.auth;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class MasterPasswordPolicyTest {

    @Test
    void rejectsShortPasswordsEvenIfRandom() {
        char[] eleven = "x9#Kq2!mLp7".toCharArray(); // 11 chars, random

        assertEquals(MasterPasswordPolicy.Problem.TOO_SHORT,
                MasterPasswordPolicy.check(eleven));
        assertFalse(MasterPasswordPolicy.isAcceptable(eleven));
        assertEquals(MasterPasswordPolicy.Problem.TOO_SHORT,
                MasterPasswordPolicy.check(new char[0]));
        assertEquals(MasterPasswordPolicy.Problem.TOO_SHORT,
                MasterPasswordPolicy.check(null));
    }

    @Test
    void rejectsLongButGuessablePasswords() {
        char[] repeated = "aaaaaaaaaaaaaaaa".toCharArray();
        char[] dictionary = "password12345678".toCharArray();

        assertEquals(MasterPasswordPolicy.Problem.TOO_WEAK,
                MasterPasswordPolicy.check(repeated));
        assertEquals(MasterPasswordPolicy.Problem.TOO_WEAK,
                MasterPasswordPolicy.check(dictionary));
        assertTrue(MasterPasswordPolicy.score(repeated) < MasterPasswordPolicy.MIN_SCORE);
    }

    @Test
    void acceptsStrongPassphrasesAndRandomPasswords() {
        char[] passphrase = "correct horse battery staple".toCharArray();
        char[] random = "x9#Kq2!mLp7&Z4@v".toCharArray();

        assertEquals(MasterPasswordPolicy.Problem.OK, MasterPasswordPolicy.check(passphrase));
        assertEquals(MasterPasswordPolicy.Problem.OK, MasterPasswordPolicy.check(random));
        assertTrue(MasterPasswordPolicy.score(random) >= MasterPasswordPolicy.MIN_SCORE);
    }

    @Test
    void neverModifiesOrWipesTheCallersPasswordArray() {
        char[] password = "x9#Kq2!mLp7&Z4@v".toCharArray();
        char[] copy = password.clone();

        MasterPasswordPolicy.check(password);
        MasterPasswordPolicy.score(password);

        assertArrayEquals(copy, password);
    }

    @Test
    void scoreIsBetweenZeroAndFour() {
        int score = MasterPasswordPolicy.score("correct horse battery staple".toCharArray());
        assertTrue(score >= 0 && score <= 4);
        assertEquals(0, MasterPasswordPolicy.score(new char[0]));
    }
}
