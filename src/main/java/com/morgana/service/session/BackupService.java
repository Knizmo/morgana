package com.morgana.service.session;

import com.morgana.model.AuditEventType;
import com.morgana.model.Category;
import com.morgana.model.DecryptedEntry;
import com.morgana.model.User;
import com.morgana.service.audit.AuditService;
import com.morgana.service.crypto.Argon2Params;
import com.morgana.service.crypto.CryptoService;
import com.morgana.service.crypto.WrappedDek;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import javax.crypto.AEADBadTagException;

/**
 * Encrypted backup export and import (issue #19).
 *
 * <p><b>File format (version 1)</b> — binary, fixed 60-byte header followed by the GCM ciphertext:
 * <pre>
 *   magic           8 bytes   "MORGANAB"
 *   formatVersion   4 bytes   int, 1
 *   argon2Version   4 bytes   int, 19
 *   memoryKiB       4 bytes   int (Argon2id m)
 *   iterations      4 bytes   int (Argon2id t)
 *   parallelism     4 bytes   int (Argon2id p)
 *   hashLength      4 bytes   int (32)
 *   salt           16 bytes   random per export
 *   iv             12 bytes   random per export
 *   ciphertext     rest       AES-256-GCM(payload) + 128-bit tag
 * </pre>
 *
 * <p>The whole 60-byte header is bound as <b>Additional Authenticated Data</b>. The payload is a
 * simple length-prefixed binary serialization of the exported entries — <b>no Java
 * deserialization</b> anywhere (OWASP A08). To open a backup, the GCM tag is verified first; only
 * a successfully authenticated payload is parsed, and only a fully parsed payload touches the
 * database (nothing is written on a tampered or malformed file).
 *
 * <p><b>Key:</b> the backup key is derived from the master password with Argon2id over the file's
 * own salt (never the vault's salt). Exporting asks for the master password again and verifies it
 * against the vault's wrapped DEK before writing anything.
 *
 * <p><b>Audit:</b> a successful export records {@link AuditEventType#EXPORT_BACKUP}; a successful
 * import records {@link AuditEventType#IMPORT_BACKUP} (and one {@code CREATE_ENTRY} per entry via
 * the session layer). The audit log never receives a secret or a service name.
 *
 * <p><b>Memory hygiene:</b> the derived key, the plaintext payload and every temporary plaintext
 * secret buffer are zeroed in {@code finally} blocks. Caller-owned arrays ({@code masterPassword})
 * are not wiped by this class.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class BackupService {

    /** Current backup file format version. */
    public static final int FORMAT_VERSION = 1;

    /** Upper bound for an imported backup file (protects against malformed huge files). */
    public static final long MAX_BACKUP_BYTES = 64L * 1024 * 1024;

    private static final byte[] MAGIC = "MORGANAB".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_LENGTH = MAGIC.length + 4 + 4 + (4 * 4)
            + CryptoService.SALT_LENGTH + CryptoService.IV_LENGTH;
    private static final int MAX_ENTRY_COUNT = 100_000;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final VaultSessionManager session;
    private final AuditService auditService;
    private final Argon2Params kdfParams;
    private final Runnable afterKeyDerived;

    /** Backup service that derives backup keys with {@link Argon2Params#DEFAULT}. */
    public BackupService(VaultSessionManager session, AuditService auditService) {
        this(session, auditService, Argon2Params.DEFAULT, () -> { });
    }

    /**
     * @param kdfParams Argon2id parameters used to derive the backup key; stored in the header and
     *     re-used by the importer (tests pass cheaper parameters; production uses the default)
     */
    public BackupService(VaultSessionManager session, AuditService auditService,
            Argon2Params kdfParams) {
        this(session, auditService, kdfParams, () -> { });
    }

    /**
     * @param afterKeyDerived package-private test seam invoked after the backup key is derived and
     *     before the vault is checked/read; production uses a no-op
     */
    BackupService(VaultSessionManager session, AuditService auditService,
            Argon2Params kdfParams, Runnable afterKeyDerived) {
        this.session = Objects.requireNonNull(session, "session");
        this.auditService = Objects.requireNonNull(auditService, "auditService");
        this.kdfParams = Objects.requireNonNull(kdfParams, "kdfParams");
        this.afterKeyDerived = Objects.requireNonNull(afterKeyDerived, "afterKeyDerived");
    }

    /**
     * Exports the unlocked vault to an encrypted backup file.
     *
     * <p>Requires an unlocked vault, re-verifies {@code masterPassword} against the vault's wrapped
     * DEK (so a typo never produces an unusable backup), encrypts every entry under a key derived
     * from {@code masterPassword} and the file's fresh salt, and records an
     * {@code EXPORT_BACKUP} audit event.
     *
     * @throws VaultLockedException if the vault is locked
     * @throws AuthenticationFailedException if {@code masterPassword} is wrong
     * @throws VaultTamperedException if the stored KDF metadata is invalid
     */
    public void exportTo(Path file, char[] masterPassword) throws IOException, SQLException,
            GeneralSecurityException, AuthenticationFailedException, VaultTamperedException {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(masterPassword, "masterPassword");
        byte[] salt = randomBytes(CryptoService.SALT_LENGTH);
        byte[] iv = randomBytes(CryptoService.IV_LENGTH);
        byte[] header = buildHeader(kdfParams, salt, iv);
        // Derive the slow key first, outside the session lock, so the lock is held only for the
        // in-memory read + serialization.
        byte[] key = CryptoService.deriveKek(masterPassword, salt, kdfParams);
        byte[] payload = null;
        try {
            afterKeyDerived.run();
            if (!session.isUnlocked()) {
                throw new VaultLockedException();
            }
            User owner = session.vaultUser()
                    .orElseThrow(() -> new IllegalStateException("No vault exists in this database"));
            verifyMasterPassword(owner, masterPassword);

            // Snapshot and serialize while holding the session monitor: an auto-lock on another
            // thread waits here instead of wiping the arrays between reading and serializing them.
            payload = session.withUnlockedEntries(BackupService::serializePayload);
            byte[] ciphertext = CryptoService.encryptWithAad(key, payload, iv, header);
            if ((long) header.length + ciphertext.length > MAX_BACKUP_BYTES) {
                throw new IOException("Vault is too large to export as a backup file");
            }
            byte[] output = new byte[header.length + ciphertext.length];
            System.arraycopy(header, 0, output, 0, header.length);
            System.arraycopy(ciphertext, 0, output, header.length, ciphertext.length);
            writeAtomically(file, output);
            auditService.recordEvent(owner.userId(), AuditEventType.EXPORT_BACKUP);
        } finally {
            CryptoService.wipe(key);
            CryptoService.wipe(payload);
        }
    }

    /**
     * Imports an encrypted backup into the currently unlocked vault.
     *
     * <p>The file is verified and parsed <b>before</b> any database write: header validation,
     * Argon2id key derivation, GCM tag verification (header as AAD), then full payload parsing.
     * Only a completely valid backup creates entries, each through
     * {@link VaultSessionManager#createEntry}. A tampered file, a wrong password or a malformed
     * payload leaves the vault unchanged.
     *
     * @param backupPassword master password the backup was exported with
     * @return number of entries imported
     * @throws VaultLockedException if the vault is locked
     * @throws InvalidBackupException if the file is malformed, tampered with, or the password is
     *         wrong
     */
    public int importFrom(Path file, char[] backupPassword)
            throws IOException, SQLException, InvalidBackupException, GeneralSecurityException {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(backupPassword, "backupPassword");
        if (!session.isUnlocked()) {
            throw new VaultLockedException();
        }
        User owner = session.vaultUser()
                .orElseThrow(() -> new IllegalStateException("No vault exists in this database"));

        long size = Files.size(file);
        if (size < HEADER_LENGTH + CryptoService.GCM_TAG_BYTES) {
            throw new InvalidBackupException("Backup file is too short");
        }
        if (size > MAX_BACKUP_BYTES) {
            throw new InvalidBackupException("Backup file exceeds the size limit");
        }
        byte[] fileBytes = Files.readAllBytes(file);
        if (fileBytes.length < HEADER_LENGTH + CryptoService.GCM_TAG_BYTES) {
            throw new InvalidBackupException("Backup file is too short");
        }
        byte[] ciphertext = Arrays.copyOfRange(fileBytes, HEADER_LENGTH, fileBytes.length);
        Header header = parseHeader(fileBytes);

        byte[] payload;
        byte[] key = CryptoService.deriveKek(backupPassword, header.salt(), header.params());
        try {
            payload = CryptoService.decryptWithAad(key, ciphertext, header.iv(), header.raw());
        } catch (AEADBadTagException e) {
            throw new InvalidBackupException(
                    "Backup file is invalid or the password is wrong", e);
        } catch (GeneralSecurityException e) {
            throw new InvalidBackupException("Backup file could not be decrypted", e);
        } finally {
            CryptoService.wipe(key);
        }

        List<ImportedEntry> parsed;
        try {
            parsed = parsePayload(payload);
        } finally {
            CryptoService.wipe(payload);
        }

        int imported;
        try {
            List<VaultSessionManager.NewEntry> batch = new ArrayList<>(parsed.size());
            for (ImportedEntry entry : parsed) {
                batch.add(new VaultSessionManager.NewEntry(entry.serviceName(), entry.username(),
                        entry.password(), entry.notes(), entry.category(),
                        entry.passwordChangedAt()));
            }
            // All entries are inserted in one transaction by the session; on failure nothing is
            // written and the parsed plaintext is wiped in the finally block below.
            imported = session.importEntries(batch).size();
        } finally {
            for (ImportedEntry entry : parsed) {
                entry.wipe();
            }
        }
        auditService.recordEvent(owner.userId(), AuditEventType.IMPORT_BACKUP);
        return imported;
    }

    // --- Master password check -------------------------------------------------------------

    private static void verifyMasterPassword(User owner, char[] masterPassword)
            throws AuthenticationFailedException, GeneralSecurityException, VaultTamperedException {
        Argon2Params vaultParams;
        WrappedDek wrapped;
        try {
            vaultParams = Argon2Params.fromStorageString(owner.argon2Params());
            wrapped = new WrappedDek(owner.encryptedDek(), owner.wrappedDekIv(), owner.kdfSalt(),
                    vaultParams);
        } catch (IllegalArgumentException e) {
            throw new VaultTamperedException("Stored KDF metadata is invalid", e);
        }
        byte[] dek;
        try {
            dek = CryptoService.unwrapDek(masterPassword, wrapped, owner.userId());
        } catch (AEADBadTagException e) {
            throw new AuthenticationFailedException("Invalid credentials");
        }
        CryptoService.wipe(dek);
    }

    // --- Header ----------------------------------------------------------------------------

    private static byte[] buildHeader(Argon2Params params, byte[] salt, byte[] iv) {
        ByteBuffer buffer = ByteBuffer.allocate(HEADER_LENGTH);
        buffer.put(MAGIC);
        buffer.putInt(FORMAT_VERSION);
        buffer.putInt(Argon2Params.ARGON2_VERSION);
        buffer.putInt(params.memoryKiB());
        buffer.putInt(params.iterations());
        buffer.putInt(params.parallelism());
        buffer.putInt(params.hashLength());
        buffer.put(salt);
        buffer.put(iv);
        return buffer.array();
    }

    private static Header parseHeader(byte[] fileBytes) throws InvalidBackupException {
        ByteBuffer buffer = ByteBuffer.wrap(fileBytes, 0, HEADER_LENGTH);
        byte[] magic = new byte[MAGIC.length];
        buffer.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new InvalidBackupException("Not a Morgana backup file");
        }
        int formatVersion = buffer.getInt();
        if (formatVersion != FORMAT_VERSION) {
            throw new InvalidBackupException(
                    "Unsupported backup format version: " + formatVersion);
        }
        int argon2Version = buffer.getInt();
        if (argon2Version != Argon2Params.ARGON2_VERSION) {
            throw new InvalidBackupException(
                    "Unsupported Argon2 version in backup header: " + argon2Version);
        }
        int memoryKiB = buffer.getInt();
        int iterations = buffer.getInt();
        int parallelism = buffer.getInt();
        int hashLength = buffer.getInt();
        Argon2Params params;
        try {
            params = new Argon2Params(memoryKiB, iterations, parallelism, hashLength);
        } catch (IllegalArgumentException e) {
            throw new InvalidBackupException("Invalid Argon2 parameters in backup header", e);
        }
        byte[] salt = new byte[CryptoService.SALT_LENGTH];
        buffer.get(salt);
        byte[] iv = new byte[CryptoService.IV_LENGTH];
        buffer.get(iv);
        byte[] rawHeader = Arrays.copyOfRange(fileBytes, 0, HEADER_LENGTH);
        return new Header(params, salt, iv, rawHeader);
    }

    // --- Payload serialization (no Java deserialization) -----------------------------------

    private static byte[] serializePayload(List<DecryptedEntry> entries) throws IOException {
        WipeableByteArrayOutputStream bytes = new WipeableByteArrayOutputStream();
        try {
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeInt(entries.size());
            for (DecryptedEntry entry : entries) {
                writeString(out, entry.serviceName());
                writeString(out, entry.username());
                writeSecret(out, entry.password());
                writeNullableSecret(out, entry.notes());
                writeString(out, entry.category().name());
                out.writeLong(entry.passwordChangedAt().getEpochSecond());
                out.writeInt(entry.passwordChangedAt().getNano());
            }
            out.flush();
            return bytes.toByteArray();
        } finally {
            bytes.wipe();
        }
    }

    private static List<ImportedEntry> parsePayload(byte[] payload) throws InvalidBackupException {
        Cursor cursor = new Cursor(payload);
        int count = cursor.readInt();
        if (count < 0 || count > MAX_ENTRY_COUNT) {
            throw new InvalidBackupException("Invalid entry count in backup payload");
        }
        List<ImportedEntry> entries = new ArrayList<>();
        try {
            for (int i = 0; i < count; i++) {
                String serviceName = cursor.readString();
                String username = cursor.readString();
                char[] password = cursor.readChars();
                char[] notes = cursor.readNullableChars();
                String categoryName = cursor.readString();
                Category category;
                try {
                    category = Category.valueOf(categoryName);
                } catch (IllegalArgumentException e) {
                    CryptoService.wipe(password);
                    CryptoService.wipe(notes);
                    throw new InvalidBackupException("Unknown category in backup payload");
                }
                long epochSecond = cursor.readLong();
                int nano = cursor.readInt();
                Instant passwordChangedAt;
                try {
                    passwordChangedAt = Instant.ofEpochSecond(epochSecond, nano);
                } catch (DateTimeException e) {
                    CryptoService.wipe(password);
                    CryptoService.wipe(notes);
                    throw new InvalidBackupException(
                            "Invalid password-change timestamp in backup payload");
                }
                entries.add(new ImportedEntry(serviceName, username, password, notes, category,
                        passwordChangedAt));
            }
            if (cursor.remaining() != 0) {
                throw new InvalidBackupException("Unexpected trailing data in backup payload");
            }
        } catch (InvalidBackupException e) {
            entries.forEach(ImportedEntry::wipe);
            throw e;
        }
        return entries;
    }

    private static void writeString(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static void writeSecret(DataOutputStream out, char[] value) throws IOException {
        byte[] bytes = toUtf8(value);
        try {
            out.writeInt(bytes.length);
            out.write(bytes);
        } finally {
            CryptoService.wipe(bytes);
        }
    }

    private static void writeNullableSecret(DataOutputStream out, char[] value)
            throws IOException {
        if (value == null) {
            out.writeInt(-1);
        } else {
            writeSecret(out, value);
        }
    }

    private static byte[] toUtf8(char[] chars) {
        ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }
        return bytes;
    }

    private static char[] fromUtf8(byte[] bytes) {
        CharBuffer buffer = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(bytes));
        char[] chars = new char[buffer.remaining()];
        buffer.get(chars);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), '\0');
        }
        return chars;
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        SECURE_RANDOM.nextBytes(bytes);
        return bytes;
    }

    private record Header(Argon2Params params, byte[] salt, byte[] iv, byte[] raw) {
    }

    private record ImportedEntry(String serviceName, String username, char[] password,
            char[] notes, Category category, Instant passwordChangedAt) {

        void wipe() {
            CryptoService.wipe(password);
            CryptoService.wipe(notes);
        }
    }

    /** Bounds-checked reader over the decrypted payload bytes. */
    private static final class Cursor {

        private final byte[] data;
        private int offset;

        private Cursor(byte[] data) {
            this.data = data;
        }

        int remaining() {
            return data.length - offset;
        }

        int readInt() throws InvalidBackupException {
            if (remaining() < 4) {
                throw new InvalidBackupException("Truncated backup payload");
            }
            int value = ((data[offset] & 0xff) << 24)
                    | ((data[offset + 1] & 0xff) << 16)
                    | ((data[offset + 2] & 0xff) << 8)
                    | (data[offset + 3] & 0xff);
            offset += 4;
            return value;
        }

        long readLong() throws InvalidBackupException {
            if (remaining() < 8) {
                throw new InvalidBackupException("Truncated backup payload");
            }
            long value = 0;
            for (int i = 0; i < 8; i++) {
                value = (value << 8) | (data[offset + i] & 0xffL);
            }
            offset += 8;
            return value;
        }

        byte[] readBytes(int length) throws InvalidBackupException {
            if (length < 0 || length > remaining()) {
                throw new InvalidBackupException("Malformed length in backup payload");
            }
            byte[] result = Arrays.copyOfRange(data, offset, offset + length);
            offset += length;
            return result;
        }

        String readString() throws InvalidBackupException {
            byte[] bytes = readBytes(readInt());
            return new String(bytes, StandardCharsets.UTF_8);
        }

        char[] readChars() throws InvalidBackupException {
            byte[] bytes = readBytes(readInt());
            try {
                return fromUtf8(bytes);
            } finally {
                CryptoService.wipe(bytes);
            }
        }

        char[] readNullableChars() throws InvalidBackupException {
            int length = readInt();
            if (length == -1) {
                return null;
            }
            byte[] bytes = readBytes(length);
            try {
                return fromUtf8(bytes);
            } finally {
                CryptoService.wipe(bytes);
            }
        }
    }

    private static void writeAtomically(Path target, byte[] content) throws IOException {
        Path absolute = target.toAbsolutePath();
        Path directory = absolute.getParent();
        if (directory == null) {
            directory = Path.of(".").toAbsolutePath();
        }
        Path temp = Files.createTempFile(directory, ".morgana-backup-", ".tmp");
        try {
            Files.write(temp, content);
            try {
                Files.move(temp, absolute, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, absolute, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /**
     * Growable buffer whose previous backing arrays are zeroed when it grows, and whose current
     * buffer is zeroed by {@link #wipe()}: no plaintext payload copy is left behind in memory.
     */
    private static final class WipeableByteArrayOutputStream extends OutputStream {

        private byte[] buffer = new byte[256];
        private int size;

        @Override
        public void write(int b) {
            ensure(1);
            buffer[size++] = (byte) b;
        }

        @Override
        public void write(byte[] bytes, int offset, int length) {
            Objects.requireNonNull(bytes, "bytes");
            ensure(length);
            System.arraycopy(bytes, offset, buffer, size, length);
            size += length;
        }

        private void ensure(int extra) {
            int required = size + extra;
            if (required > buffer.length) {
                int newCapacity = Math.max(buffer.length * 2, required);
                byte[] next = new byte[newCapacity];
                System.arraycopy(buffer, 0, next, 0, size);
                Arrays.fill(buffer, (byte) 0);
                buffer = next;
            }
        }

        byte[] toByteArray() {
            return Arrays.copyOf(buffer, size);
        }

        void wipe() {
            Arrays.fill(buffer, (byte) 0);
            size = 0;
        }
    }
}
