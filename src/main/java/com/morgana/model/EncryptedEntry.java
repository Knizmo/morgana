package com.morgana.model;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * A persisted vault entry, mirroring the {@code vault_entries} row: ciphertext only.
 *
 * <p>Every encrypted field has its own dedicated 12-byte IV (docs/CRYPTO_DESIGN.md Decision 1);
 * there is no password-derived digest (no blind HMAC) because reuse detection happens in memory
 * after unlock. Decryption is the service layer's job — this record and the DAOs only carry bytes.
 *
 * <p>Byte arrays are defensively copied on construction and on access. {@code notesEnc}/
 * {@code notesIv} are both {@code null} or both set.
 *
 * @param entryId {@code vault_entries.entry_id} (0 before insert)
 * @param userId owning {@code users.user_id}
 * @param serviceNameEnc encrypted service name
 * @param serviceNameIv dedicated IV for {@code serviceNameEnc}
 * @param usernameEnc encrypted username
 * @param usernameIv dedicated IV for {@code usernameEnc}
 * @param passwordEnc encrypted password
 * @param passwordIv dedicated IV for {@code passwordEnc}
 * @param notesEnc encrypted notes, nullable
 * @param notesIv dedicated IV for {@code notesEnc}, nullable
 * @param category plaintext entry type (fixed enum)
 * @param createdAt row creation time
 * @param updatedAt last modification time
 * @param passwordChangedAt when the stored password last changed (drives password-age scoring)
 */
public record EncryptedEntry(
        long entryId,
        long userId,
        byte[] serviceNameEnc,
        byte[] serviceNameIv,
        byte[] usernameEnc,
        byte[] usernameIv,
        byte[] passwordEnc,
        byte[] passwordIv,
        byte[] notesEnc,
        byte[] notesIv,
        Category category,
        Instant createdAt,
        Instant updatedAt,
        Instant passwordChangedAt) {

    public EncryptedEntry {
        Objects.requireNonNull(serviceNameEnc, "serviceNameEnc");
        Objects.requireNonNull(serviceNameIv, "serviceNameIv");
        Objects.requireNonNull(usernameEnc, "usernameEnc");
        Objects.requireNonNull(usernameIv, "usernameIv");
        Objects.requireNonNull(passwordEnc, "passwordEnc");
        Objects.requireNonNull(passwordIv, "passwordIv");
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(updatedAt, "updatedAt");
        Objects.requireNonNull(passwordChangedAt, "passwordChangedAt");
        if ((notesEnc == null) != (notesIv == null)) {
            throw new IllegalArgumentException(
                    "notesEnc and notesIv must both be null or both be set");
        }
        serviceNameEnc = serviceNameEnc.clone();
        serviceNameIv = serviceNameIv.clone();
        usernameEnc = usernameEnc.clone();
        usernameIv = usernameIv.clone();
        passwordEnc = passwordEnc.clone();
        passwordIv = passwordIv.clone();
        notesEnc = notesEnc == null ? null : notesEnc.clone();
        notesIv = notesIv == null ? null : notesIv.clone();
    }

    @Override
    public byte[] serviceNameEnc() {
        return serviceNameEnc.clone();
    }

    @Override
    public byte[] serviceNameIv() {
        return serviceNameIv.clone();
    }

    @Override
    public byte[] usernameEnc() {
        return usernameEnc.clone();
    }

    @Override
    public byte[] usernameIv() {
        return usernameIv.clone();
    }

    @Override
    public byte[] passwordEnc() {
        return passwordEnc.clone();
    }

    @Override
    public byte[] passwordIv() {
        return passwordIv.clone();
    }

    @Override
    public byte[] notesEnc() {
        return notesEnc == null ? null : notesEnc.clone();
    }

    @Override
    public byte[] notesIv() {
        return notesIv == null ? null : notesIv.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof EncryptedEntry entry
                && entryId == entry.entryId
                && userId == entry.userId
                && Arrays.equals(serviceNameEnc, entry.serviceNameEnc)
                && Arrays.equals(serviceNameIv, entry.serviceNameIv)
                && Arrays.equals(usernameEnc, entry.usernameEnc)
                && Arrays.equals(usernameIv, entry.usernameIv)
                && Arrays.equals(passwordEnc, entry.passwordEnc)
                && Arrays.equals(passwordIv, entry.passwordIv)
                && Arrays.equals(notesEnc, entry.notesEnc)
                && Arrays.equals(notesIv, entry.notesIv)
                && category == entry.category
                && createdAt.equals(entry.createdAt)
                && updatedAt.equals(entry.updatedAt)
                && passwordChangedAt.equals(entry.passwordChangedAt);
    }

    @Override
    public int hashCode() {
        int result = Long.hashCode(entryId);
        result = 31 * result + Long.hashCode(userId);
        result = 31 * result + Arrays.hashCode(serviceNameEnc);
        result = 31 * result + Arrays.hashCode(serviceNameIv);
        result = 31 * result + Arrays.hashCode(usernameEnc);
        result = 31 * result + Arrays.hashCode(usernameIv);
        result = 31 * result + Arrays.hashCode(passwordEnc);
        result = 31 * result + Arrays.hashCode(passwordIv);
        result = 31 * result + Arrays.hashCode(notesEnc);
        result = 31 * result + Arrays.hashCode(notesIv);
        result = 31 * result + category.hashCode();
        result = 31 * result + createdAt.hashCode();
        result = 31 * result + updatedAt.hashCode();
        result = 31 * result + passwordChangedAt.hashCode();
        return result;
    }

    @Override
    public String toString() {
        return "EncryptedEntry[entryId=" + entryId + ", userId=" + userId
                + ", serviceNameEnc=" + serviceNameEnc.length + " bytes"
                + ", usernameEnc=" + usernameEnc.length + " bytes"
                + ", passwordEnc=" + passwordEnc.length + " bytes"
                + ", notesEnc=" + (notesEnc == null ? "null" : notesEnc.length + " bytes")
                + ", category=" + category
                + ", createdAt=" + createdAt + ", updatedAt=" + updatedAt
                + ", passwordChangedAt=" + passwordChangedAt + "]";
    }
}
