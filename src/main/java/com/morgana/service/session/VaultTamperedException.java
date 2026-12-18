package com.morgana.service.session;

/**
 * Thrown when stored data fails an integrity check: a ciphertext, IV or AAD does not authenticate,
 * or the stored KDF metadata is malformed.
 *
 * <p>The session fails closed — the vault stays locked (or is locked immediately), no plaintext is
 * returned, and a {@code TAMPER_DETECTED} audit event is recorded. This is OWASP A10:2025
 * (Mishandling of Exceptional Conditions): a security failure must never degrade into a partial
 * result.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class VaultTamperedException extends Exception {

    public VaultTamperedException(String message, Throwable cause) {
        super(message, cause);
    }

    public VaultTamperedException(String message) {
        super(message);
    }
}
