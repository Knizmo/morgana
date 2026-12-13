package com.morgana.model;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * A persisted local vault owner, mirroring the {@code users} row.
 *
 * <p>Per docs/CRYPTO_DESIGN.md there is no password verifier here: {@code encryptedDek} is the DEK
 * wrapped under the KEK, and unwrapping it is what proves the master password. {@code kdfSalt},
 * {@code argon2Params}, {@code encryptedDek}, and {@code wrappedDekIv} are KDF/ciphertext material
 * only — this record never holds a password, a KEK, or an unwrapped DEK.
 *
 * <p>Byte arrays are defensively copied on construction and on access.
 *
 * @param userId {@code users.user_id} (0 before insert)
 * @param username local username, unique
 * @param kdfSalt 16-byte Argon2id salt
 * @param argon2Params serialized Argon2id parameters (version included)
 * @param encryptedDek DEK wrapped with AES-256-GCM under the KEK
 * @param wrappedDekIv 12-byte IV for the DEK wrapping
 * @param createdAt row creation time
 * @param updatedAt last modification time
 */
public record User(
        long userId,
        String username,
        byte[] kdfSalt,
        String argon2Params,
        byte[] encryptedDek,
        byte[] wrappedDekIv,
        Instant createdAt,
        Instant updatedAt) {

    public User {
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(kdfSalt, "kdfSalt");
        Objects.requireNonNull(argon2Params, "argon2Params");
        Objects.requireNonNull(encryptedDek, "encryptedDek");
        Objects.requireNonNull(wrappedDekIv, "wrappedDekIv");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(updatedAt, "updatedAt");
        kdfSalt = kdfSalt.clone();
        encryptedDek = encryptedDek.clone();
        wrappedDekIv = wrappedDekIv.clone();
    }

    @Override
    public byte[] kdfSalt() {
        return kdfSalt.clone();
    }

    @Override
    public byte[] encryptedDek() {
        return encryptedDek.clone();
    }

    @Override
    public byte[] wrappedDekIv() {
        return wrappedDekIv.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof User user
                && userId == user.userId
                && username.equals(user.username)
                && Arrays.equals(kdfSalt, user.kdfSalt)
                && argon2Params.equals(user.argon2Params)
                && Arrays.equals(encryptedDek, user.encryptedDek)
                && Arrays.equals(wrappedDekIv, user.wrappedDekIv)
                && createdAt.equals(user.createdAt)
                && updatedAt.equals(user.updatedAt);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(userId);
        result = 31 * result + username.hashCode();
        result = 31 * result + Arrays.hashCode(kdfSalt);
        result = 31 * result + argon2Params.hashCode();
        result = 31 * result + Arrays.hashCode(encryptedDek);
        result = 31 * result + Arrays.hashCode(wrappedDekIv);
        result = 31 * result + createdAt.hashCode();
        result = 31 * result + updatedAt.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "User[userId=" + userId + ", username=" + username
                + ", kdfSalt=" + kdfSalt.length + " bytes"
                + ", argon2Params=" + argon2Params
                + ", encryptedDek=" + encryptedDek.length + " bytes"
                + ", wrappedDekIv=" + wrappedDekIv.length + " bytes"
                + ", createdAt=" + createdAt + ", updatedAt=" + updatedAt + "]";
    }
}
