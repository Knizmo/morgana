package com.morgana.model;

/**
 * Entry type stored in the plaintext {@code vault_entries.category} column.
 *
 * <p>The set is fixed and identical for every user (docs/CRYPTO_DESIGN.md Decision 4): it carries
 * no service-specific information, which is why it is safe to keep out of encryption for SQL-level
 * filtering. Service <em>sensitivity</em> (Banking &gt; Social &gt; ...) is deliberately not stored —
 * the AI auditor infers it in memory from the decrypted service name.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public enum Category {
    LOGIN,
    CARD,
    API_KEY,
    NOTE
}
