package com.morgana.ui.auth;

import com.nulabinc.zxcvbn.Strength;
import com.nulabinc.zxcvbn.Zxcvbn;
import java.nio.CharBuffer;
import java.util.Arrays;

/**
 * Master-password strength policy for vault creation (OWASP A07, issue #13).
 *
 * <p>A new vault's master password must be at least 12 characters long and score 3 or more on
 * zxcvbn. The caller's {@code char[]} is never modified, stored or converted to a {@code String};
 * zxcvbn gets a temporary copy which is wiped together with its {@link Strength} result.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class MasterPasswordPolicy {

    /** Minimum length for a new master password. */
    public static final int MIN_LENGTH = 12;

    /** Minimum zxcvbn score (0-4); 3 = "safely unguessable". */
    public static final int MIN_SCORE = 3;

    private static final Zxcvbn ZXCVBN = new Zxcvbn();

    /** Result of checking a candidate master password. */
    public enum Problem {
        OK,
        TOO_SHORT,
        TOO_WEAK
    }

    private MasterPasswordPolicy() {
    }

    /**
     * Checks a candidate master password against the creation policy.
     *
     * @param password candidate password; read only, the caller keeps ownership
     */
    public static Problem check(char[] password) {
        if (password == null || password.length < MIN_LENGTH) {
            return Problem.TOO_SHORT;
        }
        return score(password) >= MIN_SCORE ? Problem.OK : Problem.TOO_WEAK;
    }

    /** @return {@code true} if the password may protect a new vault */
    public static boolean isAcceptable(char[] password) {
        return check(password) == Problem.OK;
    }

    /**
     * zxcvbn score 0-4 of the candidate, computed on a wiped temporary copy.
     *
     * @param password candidate password; read only
     */
    public static int score(char[] password) {
        if (password == null || password.length == 0) {
            return 0;
        }
        char[] copy = password.clone();
        Strength strength = null;
        try {
            synchronized (ZXCVBN) {
                strength = ZXCVBN.measure(CharBuffer.wrap(copy));
                return strength.getScore();
            }
        } finally {
            if (strength != null) {
                strength.wipe();
            }
            Arrays.fill(copy, '\0');
        }
    }
}
