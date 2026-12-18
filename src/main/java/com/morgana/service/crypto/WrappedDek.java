package com.morgana.service.crypto;

import java.util.Arrays;

/**
 * The DEK as persisted in {@code users}: encrypted under the KEK, with its own IV and the KDF
 * metadata needed to re-derive the KEK at unlock time.
 *
 * <p>Maps directly to the {@code users} columns {@code encrypted_dek}, {@code wrapped_dek_iv},
 * {@code kdf_salt}, and {@code argon2_params}. The plaintext DEK is never part of this type.
 *
 * @param encryptedDek DEK wrapped with AES-256-GCM under the KEK (ciphertext + 128-bit tag)
 * @param iv 12-byte random GCM IV for the wrapping operation
 * @param kdfSalt 16-byte random Argon2id salt used to derive the KEK
 * @param params Argon2id parameters used to derive the KEK (stored per user for upgrades)
 */
public record WrappedDek(byte[] encryptedDek, byte[] iv, byte[] kdfSalt, Argon2Params params) {

    public static final int SALT_LENGTH = 16;

    public WrappedDek {
        if (encryptedDek == null || encryptedDek.length != CryptoService.WRAPPED_DEK_LENGTH) {
            throw new IllegalArgumentException(
                    "encryptedDek must be exactly " + CryptoService.WRAPPED_DEK_LENGTH
                            + " bytes (32-byte DEK + 16-byte GCM tag)");
        }
        if (iv == null || iv.length != EncryptedPayload.IV_LENGTH) {
            throw new IllegalArgumentException(
                    "iv must be exactly " + EncryptedPayload.IV_LENGTH + " bytes");
        }
        if (kdfSalt == null || kdfSalt.length != SALT_LENGTH) {
            throw new IllegalArgumentException(
                    "kdfSalt must be exactly " + SALT_LENGTH + " bytes");
        }
        if (params == null) {
            throw new IllegalArgumentException("params must not be null");
        }
        encryptedDek = encryptedDek.clone();
        iv = iv.clone();
        kdfSalt = kdfSalt.clone();
    }

    @Override
    public byte[] encryptedDek() {
        return encryptedDek.clone();
    }

    @Override
    public byte[] iv() {
        return iv.clone();
    }

    @Override
    public byte[] kdfSalt() {
        return kdfSalt.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof WrappedDek wrapped
                && Arrays.equals(encryptedDek, wrapped.encryptedDek)
                && Arrays.equals(iv, wrapped.iv)
                && Arrays.equals(kdfSalt, wrapped.kdfSalt)
                && params.equals(wrapped.params);
    }

    @Override
    public int hashCode() {
        int result = Arrays.hashCode(encryptedDek);
        result = 31 * result + Arrays.hashCode(iv);
        result = 31 * result + Arrays.hashCode(kdfSalt);
        result = 31 * result + params.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "WrappedDek[encryptedDek=" + encryptedDek.length + " bytes, iv="
                + iv.length + " bytes, kdfSalt=" + kdfSalt.length + " bytes, params=" + params + "]";
    }
}
