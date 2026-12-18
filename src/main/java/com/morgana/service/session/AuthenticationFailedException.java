package com.morgana.service.session;

/**
 * Thrown when unlock or master-password change is rejected because the supplied master password
 * does not unwrap the stored DEK (GCM tag check failed).
 *
 * <p>Deliberately indistinguishable between "wrong password" and "unknown user", so the caller
 * cannot turn the unlock screen into a user-enumeration oracle.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class AuthenticationFailedException extends Exception {

    public AuthenticationFailedException(String message) {
        super(message);
    }
}
