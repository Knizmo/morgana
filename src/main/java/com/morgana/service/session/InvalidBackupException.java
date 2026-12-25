package com.morgana.service.session;

/**
 * Thrown when a backup file cannot be accepted: malformed or unsupported header, truncated data,
 * a wrong backup password, or a GCM tag mismatch caused by tampering.
 *
 * <p>The message is deliberately generic for authentication failures ("invalid or the password is
 * wrong") so the importer does not tell an attacker whether a tampered file had a valid structure.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class InvalidBackupException extends Exception {

    public InvalidBackupException(String message) {
        super(message);
    }

    public InvalidBackupException(String message, Throwable cause) {
        super(message, cause);
    }
}
