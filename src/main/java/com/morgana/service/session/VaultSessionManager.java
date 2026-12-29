package com.morgana.service.session;

import com.morgana.dao.UserDao;
import com.morgana.dao.VaultEntryDao;
import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.model.EncryptedEntry;
import com.morgana.model.User;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.crypto.CryptoService;
import com.morgana.service.crypto.EncryptedPayload;
import com.morgana.service.crypto.WrappedDek;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.crypto.AEADBadTagException;
import javax.sql.DataSource;

/**
 * Owns the unlocked-vault state and is the <b>single</b> service interface that produces
 * {@link DecryptedEntry} records for the UI and the AI Security Auditor.
 *
 * <p>Lifecycle: {@link #createVault} or {@link #unlock} derives the KEK, unwraps the DEK and
 * decrypts the vault into an in-memory cache; {@link #lock} wipes the DEK, every decrypted password
 * and note, and clears the cache. All other operations require {@link #isUnlocked()} to be true.
 *
 * <p>Security rules enforced here (docs/CRYPTO_DESIGN.md, docs/THREAT_MODEL.md, issue #9):
 * <ul>
 *   <li><b>Access control (A01)</b> — every read/write requires an unlocked session and only ever
 *       touches rows owned by the current user; there is no API that takes a foreign user id.</li>
 *   <li><b>Fail closed (A10)</b> — any {@link AEADBadTagException} means the database was tampered
 *       with: a {@code TAMPER_DETECTED} audit event is recorded, the vault is left locked, and no
 *       partial plaintext is returned.</li>
 *   <li><b>Crypto in one place</b> — DAOs only move ciphertext; this class is the only caller of
 *       {@link CryptoService} outside tests. It never persists plaintext, keys or passwords.</li>
 *   <li><b>Memory hygiene</b> — the DEK and all cached {@code char[]} secrets are zeroed on
 *       lock; a failed unlock or tamper wipes whatever was decrypted so far.</li>
 * </ul>
 *
 * <p>Caller-owned arrays ({@code masterPassword}, entry passwords/notes passed in) are never wiped
 * by this class; the caller zeroes them (see docs/CRYPTO_DESIGN.md Decision 5).
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class VaultSessionManager implements AutoCloseable {

    /** Field labels used in the AAD, matching the {@code vault_entries} column names. */
    public static final String FIELD_SERVICE_NAME = "service_name_enc";
    public static final String FIELD_USERNAME = "username_enc";
    public static final String FIELD_PASSWORD = "password_enc";
    public static final String FIELD_NOTES = "notes_enc";

    private final UserDao userDao;
    private final VaultEntryDao entryDao;
    private final AuditService auditService;
    private final Argon2Params creatingParams;

    private final Map<Long, DecryptedEntry> decryptedEntries = new LinkedHashMap<>();
    private final List<Runnable> lockListeners = new CopyOnWriteArrayList<>();
    private User currentUser;
    private byte[] dek;

    /** Creates a session that uses {@link Argon2Params#DEFAULT} for new vaults and password changes. */
    public VaultSessionManager(DataSource dataSource) {
        this(dataSource, Argon2Params.DEFAULT);
    }

    /**
     * @param creatingParams KDF parameters used when <b>creating</b> the vault; a master-password
     *     change always re-wraps with {@link Argon2Params#DEFAULT} inside
     *     {@link CryptoService#changeMasterPassword}. Tests pass cheaper parameters; production uses
     *     the default.
     */
    public VaultSessionManager(DataSource dataSource, Argon2Params creatingParams) {
        Objects.requireNonNull(dataSource, "dataSource");
        this.userDao = new UserDao(dataSource);
        this.entryDao = new VaultEntryDao(dataSource);
        this.auditService = new AuditService(dataSource);
        this.creatingParams = Objects.requireNonNull(creatingParams, "creatingParams");
    }

    // --- Lifecycle -------------------------------------------------------------------------

    /** @return {@code true} if a vault has been created in this database */
    public synchronized boolean hasVault() throws SQLException {
        return userDao.findFirst().isPresent();
    }

    /** @return the vault owner row (KDF metadata and wrapped DEK, never secrets) */
    public synchronized Optional<User> vaultUser() throws SQLException {
        return userDao.findFirst();
    }

    /** @return {@code true} while the DEK is in memory and {@link DecryptedEntry} records may be read */
    public synchronized boolean isUnlocked() {
        return dek != null;
    }

    /**
     * @return recorded failed-unlock attempts since the last successful unlock, read from the audit
     *     log (0 while no vault exists); the unlock screen uses it for its progressive delay
     * @throws SQLException if the audit query fails
     */
    public synchronized int failedUnlocksSinceLastUnlock() throws SQLException {
        Optional<User> owner = userDao.findFirst();
        if (owner.isEmpty()) {
            return 0;
        }
        return auditService.countFailedUnlocksSinceLastUnlock(owner.get().userId());
    }

    /**
     * Creates the single local vault and leaves it unlocked.
     *
     * <p>Generates a random DEK, wraps it under a KEK derived from {@code masterPassword} (with the
     * owner id already reserved, because the id is part of the DEK AAD), and stores the row.
     */
    public synchronized void createVault(String username, char[] masterPassword)
            throws SQLException, GeneralSecurityException {
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(masterPassword, "masterPassword");
        if (username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank");
        }
        if (masterPassword.length == 0) {
            throw new IllegalArgumentException("Master password must not be empty");
        }
        if (hasVault()) {
            throw new IllegalStateException("A vault already exists in this database");
        }

        byte[] newDek = CryptoService.generateDek();
        User created;
        try {
            created = userDao.insert(id -> {
                try {
                    WrappedDek wrapped = CryptoService.wrapDek(newDek, masterPassword, id,
                            creatingParams);
                    Instant now = Instant.now();
                    return new User(id, username, wrapped.kdfSalt(),
                            wrapped.params().toStorageString(), wrapped.encryptedDek(),
                            wrapped.iv(), now, now);
                } catch (GeneralSecurityException e) {
                    throw new IllegalStateException("Could not wrap the DEK", e);
                }
            });
        } catch (SQLException | RuntimeException e) {
            CryptoService.wipe(newDek);
            throw e;
        }

        this.currentUser = created;
        this.dek = newDek;
        decryptedEntries.clear();
        audit(AuditEventType.VAULT_CREATED, null);
    }

    /**
     * Unlocks the vault: unwraps the DEK and decrypts every entry into the in-memory cache.
     *
     * @throws AuthenticationFailedException if the password (or username) is wrong
     * @throws VaultTamperedException if stored KDF metadata or any ciphertext fails integrity checks
     */
    public synchronized void unlock(String username, char[] masterPassword)
            throws SQLException, AuthenticationFailedException, VaultTamperedException {
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(masterPassword, "masterPassword");
        if (isUnlocked()) {
            throw new IllegalStateException("The vault is already unlocked");
        }

        Optional<User> found = userDao.findByUsername(username);
        if (found.isEmpty()) {
            throw new AuthenticationFailedException("Invalid credentials");
        }
        User candidate = found.get();

        Argon2Params params;
        try {
            params = Argon2Params.fromStorageString(candidate.argon2Params());
        } catch (IllegalArgumentException e) {
            recordTamper(candidate.userId(), null, e);
            throw new VaultTamperedException("Stored KDF parameters are invalid", e);
        }

        byte[] unwrapped;
        try {
            unwrapped = CryptoService.unwrapDek(masterPassword,
                    new WrappedDek(candidate.encryptedDek(), candidate.wrappedDekIv(),
                            candidate.kdfSalt(), params),
                    candidate.userId());
        } catch (AEADBadTagException e) {
            auditFor(candidate.userId(), AuditEventType.UNLOCK_FAILED, null);
            throw new AuthenticationFailedException("Invalid credentials");
        } catch (IllegalArgumentException e) {
            recordTamper(candidate.userId(), null, e);
            throw new VaultTamperedException("Stored wrapped DEK is malformed", e);
        } catch (GeneralSecurityException e) {
            recordTamper(candidate.userId(), null, e);
            throw new VaultTamperedException("Stored DEK could not be unwrapped", e);
        }

        Map<Long, DecryptedEntry> loaded = new LinkedHashMap<>();
        try {
            for (EncryptedEntry encrypted : entryDao.findByUserId(candidate.userId())) {
                loaded.put(encrypted.entryId(), decryptEntry(unwrapped, encrypted));
            }
        } catch (AEADBadTagException | IllegalArgumentException e) {
            loaded.values().forEach(VaultSessionManager::wipeEntry);
            CryptoService.wipe(unwrapped);
            recordTamper(candidate.userId(), null, e);
            throw new VaultTamperedException("Stored vault entry failed authentication", e);
        } catch (GeneralSecurityException | SQLException e) {
            loaded.values().forEach(VaultSessionManager::wipeEntry);
            CryptoService.wipe(unwrapped);
            throw e instanceof SQLException sql ? sql
                    : new SQLException("Could not decrypt the vault", e);
        }

        this.currentUser = candidate;
        this.dek = unwrapped;
        decryptedEntries.putAll(loaded);
        audit(AuditEventType.UNLOCK, null);
    }

    /**
     * Locks the vault: wipes the DEK, every cached decrypted password and note, and clears the
     * cache. Idempotent; an audit write failure cannot prevent the wipe.
     */
    public synchronized void lock() {
        if (!isUnlocked()) {
            return;
        }
        long userId = currentUser.userId();
        wipeCache();
        CryptoService.wipe(dek);
        dek = null;
        currentUser = null;
        try {
            auditFor(userId, AuditEventType.LOCK, null);
        } catch (SQLException ignored) {
            // Locking already happened; losing one audit row is preferable to staying unlocked.
        }
        fireLockListeners();
    }

    /**
     * Registers a listener fired after any successful lock (explicit, inactivity timeout, or
     * shutdown). The UI uses this to return to the Unlock screen.
     *
     * <p>Listeners run on the thread that locked; they must not block and must tolerate being
     * called again after the next unlock/lock cycle.
     */
    public void addLockListener(Runnable listener) {
        lockListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    /** Removes a previously registered lock listener. */
    public void removeLockListener(Runnable listener) {
        lockListeners.remove(listener);
    }

    private void fireLockListeners() {
        for (Runnable listener : lockListeners) {
            try {
                listener.run();
            } catch (RuntimeException ignored) {
                // A broken UI listener must not undo a completed lock.
            }
        }
    }

    @Override
    public void close() {
        lock();
    }

    /**
     * Re-wraps the DEK under a KEK derived from {@code newPassword}; the vault stays unlocked and no
     * entry is re-encrypted.
     *
     * @throws AuthenticationFailedException if {@code currentPassword} does not unwrap the DEK
     */
    public synchronized void changeMasterPassword(char[] currentPassword, char[] newPassword)
            throws SQLException, GeneralSecurityException, AuthenticationFailedException,
            VaultTamperedException {
        requireUnlocked();
        Objects.requireNonNull(currentPassword, "currentPassword");
        Objects.requireNonNull(newPassword, "newPassword");
        if (newPassword.length == 0) {
            throw new IllegalArgumentException("New master password must not be empty");
        }

        WrappedDek current;
        try {
            current = new WrappedDek(currentUser.encryptedDek(), currentUser.wrappedDekIv(),
                    currentUser.kdfSalt(), Argon2Params.fromStorageString(currentUser.argon2Params()));
        } catch (IllegalArgumentException e) {
            recordTamper(currentUser.userId(), null, e);
            throw new VaultTamperedException("Stored KDF metadata is invalid", e);
        }

        WrappedDek rewrapped;
        try {
            rewrapped = CryptoService.changeMasterPassword(currentPassword, newPassword, current,
                    currentUser.userId());
        } catch (AEADBadTagException e) {
            throw new AuthenticationFailedException("Invalid credentials");
        }

        boolean updated = userDao.updateWrappedDek(currentUser.userId(), rewrapped.kdfSalt(),
                rewrapped.params().toStorageString(), rewrapped.encryptedDek(), rewrapped.iv());
        if (!updated) {
            throw new SQLException("The vault owner row disappeared during the password change");
        }
        currentUser = userDao.findById(currentUser.userId()).orElseThrow(
                () -> new SQLException("The vault owner row disappeared after the password change"));
        audit(AuditEventType.MASTER_PASSWORD_CHANGED, null);
    }

    // --- Read API (the AI/cybersec interface) ----------------------------------------------

    /**
     * Returns a snapshot of the decrypted vault.
     *
     * <p>The returned records are the live cache entries: their {@code char[]} password/notes
     * arrays are the same arrays {@link #lock()} wipes. Callers (UI, AI auditor) must not modify or
     * wipe them, and must not retain them after locking or after the next vault change.
     *
     * @return an immutable snapshot of the decrypted vault
     * @throws VaultLockedException if the vault is locked
     */
    public synchronized List<DecryptedEntry> getEntries() {
        requireUnlocked();
        return List.copyOf(decryptedEntries.values());
    }

    /**
     * Returns one decrypted entry from the live cache.
     *
     * <p>The same array-ownership contract as {@link #getEntries()} applies: do not modify or wipe
     * the password/notes arrays, and do not retain them past {@link #lock()}.
     *
     * @return the decrypted entry, or empty if this vault has no such entry
     * @throws VaultLockedException if the vault is locked
     */
    public synchronized Optional<DecryptedEntry> getEntry(long entryId) {
        requireUnlocked();
        return Optional.ofNullable(decryptedEntries.get(entryId));
    }

    /**
     * Lists the decrypted entries of one category using the owner-scoped SQL filter from #36
     * ({@code VaultEntryDao.findByUserIdAndCategory}) and mapping its row ids to the unlocked
     * cache. Only callable while unlocked.
     *
     * @throws VaultLockedException if the vault is locked
     * @throws SQLException if the query fails or the database row is not part of this session
     */
    public synchronized List<DecryptedEntry> getEntriesByCategory(Category category)
            throws SQLException {
        requireUnlocked();
        Objects.requireNonNull(category, "category");
        long ownerId = currentUser.userId();
        List<EncryptedEntry> matching = entryDao.findByUserIdAndCategory(ownerId, category);
        List<DecryptedEntry> result = new ArrayList<>(matching.size());
        for (EncryptedEntry encrypted : matching) {
            DecryptedEntry cached = decryptedEntries.get(encrypted.entryId());
            if (cached == null) {
                throw new SQLException("Entry " + encrypted.entryId()
                        + " exists in the database but not in the unlocked vault"
                        + " (data integrity error)");
            }
            result.add(cached);
        }
        return List.copyOf(result);
    }

    /**
     * Counts the user's entries per category with the owner-scoped SQL count query from #36
     * ({@code VaultEntryDao.countByUserIdAndCategory}). Only callable while unlocked.
     *
     * @throws VaultLockedException if the vault is locked
     */
    public synchronized Map<Category, Long> countEntriesByCategory() throws SQLException {
        requireUnlocked();
        long ownerId = currentUser.userId();
        Map<Category, Long> counts = new EnumMap<>(Category.class);
        for (Category category : Category.values()) {
            counts.put(category, entryDao.countByUserIdAndCategory(ownerId, category));
        }
        return Collections.unmodifiableMap(counts);
    }

    /**
     * Records in the audit log that the user revealed a stored secret in the UI
     * ({@link AuditEventType#REVEAL_PASSWORD}), tied to {@code entryId}. Requires an unlocked vault
     * and an entry that belongs to it.
     *
     * @throws VaultLockedException if the vault is locked
     * @throws IllegalArgumentException if the entry is not part of this vault
     */
    public synchronized void recordSecretReveal(long entryId) throws SQLException {
        requireUnlocked();
        if (!decryptedEntries.containsKey(entryId)) {
            throw new IllegalArgumentException("No entry " + entryId + " in this vault");
        }
        audit(AuditEventType.REVEAL_PASSWORD, entryId);
    }

    /**
     * Records in the audit log that the user copied a stored password to the clipboard
     * ({@link AuditEventType#COPY_PASSWORD}), tied to {@code entryId}. Requires an unlocked vault
     * and an entry that belongs to it.
     *
     * @throws VaultLockedException if the vault is locked
     * @throws IllegalArgumentException if the entry is not part of this vault
     */
    public synchronized void recordSecretCopy(long entryId) throws SQLException {
        requireUnlocked();
        if (!decryptedEntries.containsKey(entryId)) {
            throw new IllegalArgumentException("No entry " + entryId + " in this vault");
        }
        audit(AuditEventType.COPY_PASSWORD, entryId);
    }

    /**
     * Runs {@code reader} over the live decrypted cache while holding this session's monitor.
     *
     * <p>Used by backup export: because {@code lock()} is synchronized on the same monitor, an
     * auto-lock on another thread cannot wipe the arrays while they are being serialized. The
     * reader must treat the arrays as read-only, must not retain them, and must not call a session
     * method that expects a different state.
     *
     * @throws VaultLockedException if the vault is locked when the reader starts
     */
    public synchronized <T> T withUnlockedEntries(UnlockedEntriesReader<T> reader)
            throws IOException {
        requireUnlocked();
        Objects.requireNonNull(reader, "reader");
        return reader.read(List.copyOf(decryptedEntries.values()));
    }

    /** Callback for {@link #withUnlockedEntries(UnlockedEntriesReader)}. */
    @FunctionalInterface
    public interface UnlockedEntriesReader<T> {
        T read(List<DecryptedEntry> entries) throws IOException;
    }

    /**
     * Plaintext fields for one entry created in a batch (backup import / restore).
     *
     * <p>The caller owns {@code password}/{@code notes} and wipes them when done; the session never
     * wipes caller-owned arrays. {@code passwordChangedAt} restores the password age; {@code null}
     * means "now".
     */
    public record NewEntry(String serviceName, String username, char[] password, char[] notes,
            Category category, Instant passwordChangedAt) {

        public NewEntry {
            Objects.requireNonNull(serviceName, "serviceName");
            Objects.requireNonNull(username, "username");
            Objects.requireNonNull(password, "password");
            Objects.requireNonNull(category, "category");
        }
    }

    // --- Write API -------------------------------------------------------------------------

    /**
     * Encrypts and stores a new entry, using the transactional insert from #31 so the row's id is
     * known before encryption (it is part of the AAD).
     */
    public synchronized DecryptedEntry createEntry(String serviceName, String username,
            char[] password, char[] notes, Category category)
            throws SQLException, GeneralSecurityException {
        requireUnlocked();
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(category, "category");

        long ownerId = currentUser.userId();
        EncryptedEntry stored = entryDao.insert(ownerId, id -> {
            try {
                return encryptEntry(id, ownerId, serviceName, username, password, notes, category);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Could not encrypt the entry", e);
            }
        });

        DecryptedEntry decrypted = new DecryptedEntry(stored.entryId(), serviceName, username,
                password.clone(), notes == null ? null : notes.clone(), category,
                stored.updatedAt(), stored.passwordChangedAt());
        decryptedEntries.put(decrypted.entryId(), decrypted);
        audit(AuditEventType.CREATE_ENTRY, decrypted.entryId());
        return decrypted;
    }

    /**
     * Creates several entries in one database transaction (backup import / restore).
     *
     * <p>Every entry is encrypted inside a single {@code VaultEntryDao.insertAll} transaction, with
     * its reserved {@code entry_id} in the AAD. Either all entries are stored or none is; a failed
     * insert leaves the database and the in-memory cache unchanged. The vendor-supplied
     * {@code passwordChangedAt} is preserved so restored entries keep their real password age.
     *
     * @return the created decrypted entries in input order
     */
    public synchronized List<DecryptedEntry> importEntries(List<NewEntry> entries)
            throws SQLException, GeneralSecurityException {
        requireUnlocked();
        Objects.requireNonNull(entries, "entries");
        if (entries.isEmpty()) {
            return List.of();
        }
        long ownerId = currentUser.userId();
        List<EncryptedEntry> stored = entryDao.insertAll(ownerId, entries, (source, id) -> {
            try {
                return encryptEntry(id, ownerId, source.serviceName(), source.username(),
                        source.password(), source.notes(), source.category(),
                        source.passwordChangedAt());
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Could not encrypt the entry", e);
            }
        });

        List<DecryptedEntry> created = new ArrayList<>(entries.size());
        for (int i = 0; i < entries.size(); i++) {
            NewEntry source = entries.get(i);
            EncryptedEntry row = stored.get(i);
            DecryptedEntry decrypted = new DecryptedEntry(row.entryId(), source.serviceName(),
                    source.username(), source.password().clone(),
                    source.notes() == null ? null : source.notes().clone(), source.category(),
                    row.updatedAt(), row.passwordChangedAt());
            decryptedEntries.put(row.entryId(), decrypted);
            created.add(decrypted);
        }
        for (DecryptedEntry decrypted : created) {
            audit(AuditEventType.CREATE_ENTRY, decrypted.entryId());
        }
        return List.copyOf(created);
    }

    /**
     * Re-encrypts and stores every field of an existing entry owned by the current user.
     *
     * @return the updated decrypted view
     * @throws IllegalArgumentException if the entry does not belong to this vault
     */
    public synchronized DecryptedEntry updateEntry(long entryId, String serviceName,
            String username, char[] password, char[] notes, Category category)
            throws SQLException, GeneralSecurityException {
        requireUnlocked();
        Objects.requireNonNull(serviceName, "serviceName");
        Objects.requireNonNull(username, "username");
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(category, "category");
        DecryptedEntry existing = decryptedEntries.get(entryId);
        if (existing == null) {
            throw new IllegalArgumentException("No entry " + entryId + " in this vault");
        }

        long ownerId = currentUser.userId();
        // Ciphertexts change on every write (fresh IV), so the only reliable signal is the
        // plaintext comparison made here where the previous password is still available.
        boolean passwordChanged = !Arrays.equals(existing.password(), password);
        EncryptedEntry replacement = encryptEntry(entryId, ownerId, serviceName, username,
                password, notes, category);
        boolean updated = entryDao.update(ownerId, replacement, passwordChanged);
        if (!updated) {
            throw new SQLException("Entry " + entryId + " disappeared during the update");
        }
        EncryptedEntry stored = entryDao.findById(entryId).orElseThrow(
                () -> new SQLException("Entry " + entryId + " disappeared after the update"));

        DecryptedEntry decrypted = new DecryptedEntry(entryId, serviceName, username,
                password.clone(), notes == null ? null : notes.clone(), category,
                stored.updatedAt(), stored.passwordChangedAt());
        wipeEntry(decryptedEntries.put(entryId, decrypted));
        audit(AuditEventType.UPDATE_ENTRY, entryId);
        return decrypted;
    }

    /**
     * Deletes an entry owned by the current user; its audit history survives with a null entry id.
     *
     * @throws IllegalArgumentException if the entry does not belong to this vault
     */
    public synchronized void deleteEntry(long entryId) throws SQLException {
        requireUnlocked();
        DecryptedEntry existing = decryptedEntries.get(entryId);
        if (existing == null) {
            throw new IllegalArgumentException("No entry " + entryId + " in this vault");
        }
        long ownerId = currentUser.userId();
        boolean deleted = entryDao.deleteById(ownerId, entryId);
        if (!deleted) {
            throw new SQLException("Entry " + entryId + " disappeared during the delete");
        }
        wipeEntry(decryptedEntries.remove(entryId));
        // Audit after the delete: the row is gone, so the event carries no entry reference
        // (the FK would reject a dangling id).
        audit(AuditEventType.DELETE_ENTRY, null);
    }

    // --- Crypto plumbing -------------------------------------------------------------------

    private EncryptedEntry encryptEntry(long entryId, long ownerId, String serviceName,
            String username, char[] password, char[] notes, Category category)
            throws GeneralSecurityException {
        return encryptEntry(entryId, ownerId, serviceName, username, password, notes, category,
                Instant.now());
    }

    private EncryptedEntry encryptEntry(long entryId, long ownerId, String serviceName,
            String username, char[] password, char[] notes, Category category,
            Instant passwordChangedAt) throws GeneralSecurityException {
        byte[] passwordBytes = toBytes(password);
        byte[] notesBytes = notes == null ? null : toBytes(notes);
        try {
            EncryptedPayload serviceNameField = CryptoService.encrypt(dek,
                    serviceName.getBytes(StandardCharsets.UTF_8), entryId, FIELD_SERVICE_NAME);
            EncryptedPayload usernameField = CryptoService.encrypt(dek,
                    username.getBytes(StandardCharsets.UTF_8), entryId, FIELD_USERNAME);
            EncryptedPayload passwordField = CryptoService.encrypt(dek, passwordBytes,
                    entryId, FIELD_PASSWORD);
            EncryptedPayload notesField = notesBytes == null ? null
                    : CryptoService.encrypt(dek, notesBytes, entryId, FIELD_NOTES);

            Instant now = Instant.now();
            Instant changedAt = passwordChangedAt == null ? now : passwordChangedAt;
            return new EncryptedEntry(entryId, ownerId,
                    serviceNameField.ciphertext(), serviceNameField.iv(),
                    usernameField.ciphertext(), usernameField.iv(),
                    passwordField.ciphertext(), passwordField.iv(),
                    notesField == null ? null : notesField.ciphertext(),
                    notesField == null ? null : notesField.iv(),
                    category, now, now, changedAt);
        } finally {
            // Plaintext copies of the secret fields must not outlive the encryption call.
            CryptoService.wipe(passwordBytes);
            CryptoService.wipe(notesBytes);
        }
    }

    private DecryptedEntry decryptEntry(byte[] key, EncryptedEntry entry)
            throws GeneralSecurityException {
        String serviceName = decryptString(key, entry.serviceNameEnc(), entry.serviceNameIv(),
                entry.entryId(), FIELD_SERVICE_NAME);
        String username = decryptString(key, entry.usernameEnc(), entry.usernameIv(),
                entry.entryId(), FIELD_USERNAME);
        char[] password = decryptChars(key, entry.passwordEnc(), entry.passwordIv(),
                entry.entryId(), FIELD_PASSWORD);
        char[] notes = entry.notesEnc() == null ? null
                : decryptChars(key, entry.notesEnc(), entry.notesIv(), entry.entryId(),
                        FIELD_NOTES);
        return new DecryptedEntry(entry.entryId(), serviceName, username, password, notes,
                entry.category(), entry.updatedAt(), entry.passwordChangedAt());
    }

    /** Decrypts a field whose plaintext is a display string (service name, username). */
    private String decryptString(byte[] key, byte[] ciphertext, byte[] iv, long entryId,
            String field) throws GeneralSecurityException {
        byte[] plaintext = CryptoService.decrypt(key, ciphertext, iv, entryId, field);
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            CryptoService.wipe(plaintext);
        }
    }

    /** Decrypts a secret field into a wipeable {@code char[]} (password, notes). */
    private char[] decryptChars(byte[] key, byte[] ciphertext, byte[] iv, long entryId,
            String field) throws GeneralSecurityException {
        byte[] plaintext = CryptoService.decrypt(key, ciphertext, iv, entryId, field);
        try {
            return toChars(plaintext);
        } finally {
            CryptoService.wipe(plaintext);
        }
    }

    // --- Helpers ---------------------------------------------------------------------------

    private void requireUnlocked() {
        if (dek == null || currentUser == null) {
            throw new VaultLockedException();
        }
    }

    private void audit(AuditEventType eventType, Long entryId) throws SQLException {
        auditFor(currentUser.userId(), eventType, entryId);
    }

    private void auditFor(long userId, AuditEventType eventType, Long entryId) throws SQLException {
        auditService.recordEvent(userId, eventType, entryId);
    }

    private void recordTamper(long userId, Long entryId, Exception cause) {
        try {
            auditFor(userId, AuditEventType.TAMPER_DETECTED, entryId);
        } catch (SQLException ignored) {
            // The exception that triggered tamper handling is the one that matters.
        }
    }

    private void wipeCache() {
        decryptedEntries.values().forEach(VaultSessionManager::wipeEntry);
        decryptedEntries.clear();
    }

    private static void wipeEntry(DecryptedEntry entry) {
        if (entry != null) {
            CryptoService.wipe(entry.password());
            CryptoService.wipe(entry.notes());
        }
    }

    private static byte[] toBytes(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }
        return bytes;
    }

    private static char[] toChars(byte[] bytes) {
        CharBuffer buffer = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes));
        char[] chars = new char[buffer.remaining()];
        buffer.get(chars);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), '\0');
        }
        return chars;
    }
}
