package com.morgana.service.session;

/**
 * Thrown when an operation needs an unlocked vault but the session is locked.
 *
 * <p>Unchecked on purpose: the UI gates actions on {@link VaultSessionManager#isUnlocked()}, so a
 * locked call is a programming error rather than a user-facing outcome.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class VaultLockedException extends IllegalStateException {

    public VaultLockedException() {
        super("The vault is locked");
    }
}
