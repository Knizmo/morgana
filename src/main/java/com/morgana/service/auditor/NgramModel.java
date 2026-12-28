package com.morgana.service.auditor;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Objects;

/**
 * Measures how unusual a password's character sequence is, compared with leaked passwords.
 *
 * <p>zxcvbn only recognises words in its own dictionaries. This also recognises text that merely
 * looks like what people type: every three letters of {@code ladylynn} are common, while
 * {@code k7Rw2pXq9} has none that are. The model is a table with one number per sequence of three
 * characters: how surprising the third one is after the first two.
 *
 * <p>The table is counted by {@code tools/training/TrainModel.java} from the training split only
 * (#58). It is read as plain bytes, never deserialized (OWASP A08), and holds statistics over
 * three characters at a time, not passwords.
 */
public final class NgramModel {

    /** Marks the start and the end of a password. */
    public static final int BOUNDARY = 0;

    /** Boundary, the 95 printable ASCII characters, and one symbol for everything else. */
    public static final int SYMBOLS = 97;

    /** One byte per (first, second, third) symbol. */
    public static final int TABLE_SIZE = SYMBOLS * SYMBOLS * SYMBOLS;

    /** A table byte is {@code -log10(probability) * SCALE}, capped at 255. */
    public static final double SCALE = 50.0;

    private static final String RESOURCE = "/models/ngrams.bin";

    private final byte[] table;

    /** @param table {@link #TABLE_SIZE} bytes, indexed by {@link #index} */
    public NgramModel(byte[] table) {
        if (Objects.requireNonNull(table, "table").length != TABLE_SIZE) {
            throw new IllegalArgumentException("n-gram table has the wrong size: " + table.length);
        }
        this.table = table.clone();
    }

    /** @throws UncheckedIOException if the table is missing, so the audit reports itself unavailable */
    static NgramModel loadFromClasspath() {
        try (InputStream in = NgramModel.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IOException("n-gram table not on classpath: " + RESOURCE);
            }
            return new NgramModel(in.readAllBytes());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Position in the table of {@code third} following {@code first} and {@code second}. */
    public static int index(int first, int second, int third) {
        return (first * SYMBOLS + second) * SYMBOLS + third;
    }

    /** The symbol (1 to 96) of one character. */
    public static int symbolOf(char c) {
        return c >= ' ' && c <= '~' ? c - ' ' + 1 : SYMBOLS - 1;
    }

    /**
     * log10 of how many guesses an attacker who tries common letter patterns first would need,
     * roughly. Higher means more unusual.
     *
     * @param password read only; nothing about it is kept
     */
    double surprise(char[] password) {
        int first = BOUNDARY;
        int second = BOUNDARY;
        long sum = 0;
        for (int i = 0; i <= password.length; i++) {
            int third = i < password.length ? symbolOf(password[i]) : BOUNDARY;
            sum += Byte.toUnsignedInt(table[index(first, second, third)]);
            first = second;
            second = third;
        }
        return sum / SCALE;
    }
}
