package com.morgana.service.crypto;

import java.util.Arrays;

/**
 * One encrypted vault field: GCM ciphertext (including the 128-bit tag) plus its dedicated random
 * 96-bit IV.
 *
 * <p>Each ciphertext field in {@code vault_entries} has its own payload — the IV is never shared
 * across fields or rows (docs/CRYPTO_DESIGN.md Decision 1).
 *
 * @param ciphertext AES-GCM ciphertext with the authentication tag appended
 * @param iv 12-byte random GCM IV used for this ciphertext
 */
public record EncryptedPayload(byte[] ciphertext, byte[] iv) {

    public static final int IV_LENGTH = 12;

    public EncryptedPayload {
        if (ciphertext == null || ciphertext.length == 0) {
            throw new IllegalArgumentException("ciphertext must not be empty");
        }
        if (iv == null || iv.length != IV_LENGTH) {
            throw new IllegalArgumentException(
                    "iv must be exactly " + IV_LENGTH + " bytes (96-bit GCM nonce)");
        }
        ciphertext = ciphertext.clone();
        iv = iv.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }

    @Override
    public byte[] iv() {
        return iv.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof EncryptedPayload payload
                && Arrays.equals(ciphertext, payload.ciphertext)
                && Arrays.equals(iv, payload.iv);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(ciphertext) + Arrays.hashCode(iv);
    }

    @Override
    public String toString() {
        return "EncryptedPayload[ciphertext=" + ciphertext.length + " bytes, iv="
                + iv.length + " bytes]";
    }
}
