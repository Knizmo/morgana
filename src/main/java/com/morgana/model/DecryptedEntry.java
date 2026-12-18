package com.morgana.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Transient, fully decrypted view of a vault entry — the cybersec/AI interface type.
 *
 * <p>Produced by the session layer only while the vault is unlocked and handed to the UI and the
 * AI Security Auditor; it is <b>never persisted</b> by a DAO and never constructed by one. Per
 * docs/CRYPTO_DESIGN.md Decision 5 the {@code password}/{@code notes} arrays are caller-owned and
 * must be zeroed (e.g. {@code Arrays.fill(password, '\0')}) on lock/timeout/exit.
 *
 * <p>{@code serviceName} and {@code username} are plain {@code String}s for AI feature extraction
 * (entropy, Levenshtein similarity); the secret fields stay in mutable arrays so they can be wiped.
 *
 * @param entryId id of the {@code vault_entries} row
 * @param serviceName decrypted service name (e.g. "Bank of Example")
 * @param username decrypted username
 * @param password decrypted password, caller-owned and must be wiped
 * @param notes decrypted notes, nullable, caller-owned and must be wiped
 * @param category entry type
 * @param updatedAt last modification time
 * @param passwordChangedAt when the password last changed (drives password-age checks)
 */
public record DecryptedEntry(
        long entryId,
        String serviceName,
        String username,
        char[] password,
        char[] notes,
        Category category,
        Instant updatedAt,
        Instant passwordChangedAt) {

    public DecryptedEntry {
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(updatedAt, "updatedAt");
        Objects.requireNonNull(passwordChangedAt, "passwordChangedAt");
    }
}
