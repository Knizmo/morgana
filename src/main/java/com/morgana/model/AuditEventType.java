package com.morgana.model;

/**
 * The fixed set of security events stored in {@code audit_logs.event_type}.
 *
 * <p>Event types come from this enum and never from free text (OWASP A09, issue #18): the audit
 * log must not become a second, unencrypted place where attacker-controlled strings (or secrets)
 * end up. The database stores {@link #name()}; {@code AuditLogDao} reads it back strictly and
 * rejects unknown values as a data-integrity error.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public enum AuditEventType {

    /** A new vault was created. */
    VAULT_CREATED,

    /** The vault was unlocked with the correct master password. */
    UNLOCK,

    /** An unlock attempt failed (wrong username or wrong master password). */
    UNLOCK_FAILED,

    /** The vault was locked (explicitly, by inactivity timeout, or on shutdown). */
    LOCK,

    /** A vault entry was created. */
    CREATE_ENTRY,

    /** A vault entry was updated. */
    UPDATE_ENTRY,

    /** A vault entry was deleted. */
    DELETE_ENTRY,

    /** A stored secret was revealed in the UI after an explicit user action. */
    REVEAL_PASSWORD,

    /** A stored secret was copied to the system clipboard. */
    COPY_PASSWORD,

    /** The master password was changed (DEK re-wrapped). */
    MASTER_PASSWORD_CHANGED,

    /** Stored data failed GCM authentication or failed a data-integrity check. */
    TAMPER_DETECTED,

    /** The vault was exported as an encrypted backup file. */
    EXPORT_BACKUP,

    /** An encrypted backup file was imported into the vault. */
    IMPORT_BACKUP,

    /** Entries were imported from another password manager's export file (#38). */
    IMPORT,

    /** An AI Security Auditor run completed; the event carries the risk-score snapshot. */
    AUDIT_RUN
}
