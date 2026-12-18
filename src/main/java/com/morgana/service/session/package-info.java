/**
 * Unlocked-vault state and the app's single decrypted-entry interface.
 *
 * <p>{@link com.morgana.service.session.VaultSessionManager} owns the lifecycle: create vault,
 * unlock, lock, change master password, and entry CRUD. It is the only class outside the crypto
 * package that calls {@code CryptoService}; the DAOs underneath only see ciphertext.
 *
 * <p><b>AI/cybersec contract:</b> the AI Security Auditor and the UI consume
 * {@code List<DecryptedEntry>} from {@link com.morgana.service.session.VaultSessionManager#getEntries()}
 * and {@code getEntry(long)} — those methods return data only while the vault is unlocked and throw
 * {@link com.morgana.service.session.VaultLockedException} otherwise. Nothing password-derived is
 * persisted; reuse detection happens in memory over that list (docs/CRYPTO_DESIGN.md Decision 3).
 *
 * <p><b>Security behaviour:</b> every operation is scoped to the current vault owner (A01); any
 * authentication failure on stored data records {@code TAMPER_DETECTED} and fails closed with
 * {@link com.morgana.service.session.VaultTamperedException} (A10); {@code lock()} zeroes the DEK
 * and every cached password/note buffer.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
package com.morgana.service.session;
