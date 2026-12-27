package com.morgana.service.crypto;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * All key-hierarchy and vault-field cryptography for Morgana.
 *
 * <p>Implements docs/CRYPTO_DESIGN.md exactly:
 * <ul>
 *   <li><b>KEK</b> — Argon2id over the master password and a 16-byte random salt, 256-bit output.</li>
 *   <li><b>DEK</b> — random 256-bit key from {@link SecureRandom}, stored only wrapped under the
 *       KEK with AES-256-GCM and {@code user_id} as AAD.</li>
 *   <li><b>Fields</b> — {@code AES/GCM/NoPadding}, a fresh random 12-byte IV per ciphertext, 128-bit
 *       tag. Vault fields bind {@code entry_id} (plus the field label) as AAD so ciphertexts cannot
 *       be swapped across rows or between columns; DEK wrapping binds {@code user_id}.</li>
 * </ul>
 *
 * <p><b>Memory ownership:</b> the service never wipes arrays supplied by the caller (master
 * password {@code char[]}, DEK, plaintext). The caller owns them and must zero them when done, per
 * docs/CRYPTO_DESIGN.md Decision 5 — e.g. {@code Arrays.fill(password, '\0')} or
 * {@link #wipe(char[])}. Every temporary buffer the service allocates (UTF-8 password bytes, derived
 * KEK, unwrapped DEK during a re-wrap) is zeroed in a {@code finally} block.
 *
 * <p>Owner: Yushi5058 (area-cybersec). See docs/STRUCTURE.md.
 */
public final class CryptoService {

    /** Size of the random data encryption key (256 bits). */
    public static final int DEK_LENGTH = 32;

    /** Size of the derived key encryption key (256 bits). */
    public static final int KEK_LENGTH = 32;

    /** Size of the random Argon2id salt in bytes. */
    public static final int SALT_LENGTH = 16;

    /** Size of the GCM nonce in bytes (96 bits). */
    public static final int IV_LENGTH = 12;

    /** GCM authentication tag length in bits. */
    public static final int GCM_TAG_BITS = 128;

    /** GCM authentication tag length in bytes. */
    public static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;

    /** Exact size of a wrapped DEK: the 32-byte DEK plus the 16-byte tag. */
    public static final int WRAPPED_DEK_LENGTH = DEK_LENGTH + GCM_TAG_BYTES;

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String KEY_ALGORITHM = "AES";
    private static final String AAD_PREFIX = "morgana:v1:";
    private static final String AAD_SEPARATOR = "|";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoService() {
    }

    // --- Argon2id KEK derivation -----------------------------------------------------------

    /**
     * Derives a 256-bit KEK from the master password with Argon2id (version 19).
     *
     * <p>The password is encoded to UTF-8 without creating a {@code String}; the temporary
     * password bytes are zeroed before returning. Caller-supplied arrays are not wiped.
     *
     * @param password master password (caller-owned, not wiped)
     * @param salt 16-byte random salt (caller-owned, not secret)
     * @param params Argon2id parameters to use
     * @return 32-byte KEK — caller must {@link #wipe(byte[]) wipe} it when done
     */
    public static byte[] deriveKek(char[] password, byte[] salt, Argon2Params params) {
        Objects.requireNonNull(password, "password");
        Objects.requireNonNull(salt, "salt");
        Objects.requireNonNull(params, "params");
        if (salt.length != SALT_LENGTH) {
            throw new IllegalArgumentException(
                    "salt must be exactly " + SALT_LENGTH + " bytes");
        }

        Argon2Parameters argon2Parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Params.ARGON2_VERSION)
                .withSalt(salt)
                .withMemoryAsKB(params.memoryKiB())
                .withIterations(params.iterations())
                .withParallelism(params.parallelism())
                .build();

        byte[] passwordBytes = null;
        ByteBuffer encoded = null;
        try {
            encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
            passwordBytes = new byte[encoded.remaining()];
            encoded.get(passwordBytes);

            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(argon2Parameters);
            byte[] kek = new byte[params.hashLength()];
            generator.generateBytes(passwordBytes, kek);
            return kek;
        } finally {
            wipe(passwordBytes);
            if (encoded != null && encoded.hasArray()) {
                wipe(encoded.array());
            }
        }
    }

    // --- DEK generation and wrapping -------------------------------------------------------

    /** @return a fresh random 256-bit DEK — caller must {@link #wipe(byte[]) wipe} it when done */
    public static byte[] generateDek() {
        byte[] dek = new byte[DEK_LENGTH];
        SECURE_RANDOM.nextBytes(dek);
        return dek;
    }

    /**
     * Generates a 16-byte salt and wraps {@code dek} under a KEK derived from
     * {@code masterPassword} with {@link Argon2Params#DEFAULT}.
     */
    public static WrappedDek wrapDek(byte[] dek, char[] masterPassword, long userId)
            throws GeneralSecurityException {
        return wrapDek(dek, masterPassword, userId, Argon2Params.DEFAULT);
    }

    /**
     * Wraps {@code dek} with AES-256-GCM under a freshly derived KEK. A new 16-byte salt and a new
     * 12-byte IV are generated on every call; {@code userId} is bound as AAD so the wrapped DEK
     * cannot be moved to another user row.
     */
    public static WrappedDek wrapDek(byte[] dek, char[] masterPassword, long userId,
            Argon2Params params) throws GeneralSecurityException {
        Objects.requireNonNull(dek, "dek");
        Objects.requireNonNull(masterPassword, "masterPassword");
        Objects.requireNonNull(params, "params");
        if (dek.length != DEK_LENGTH) {
            throw new IllegalArgumentException(
                    "dek must be exactly " + DEK_LENGTH + " bytes");
        }

        byte[] salt = randomBytes(SALT_LENGTH);
        byte[] kek = deriveKek(masterPassword, salt, params);
        byte[] iv = randomBytes(IV_LENGTH);
        try {
            byte[] wrapped = gcm(Cipher.ENCRYPT_MODE, kek, iv, userAad(userId), dek);
            return new WrappedDek(wrapped, iv, salt, params);
        } finally {
            wipe(kek);
        }
    }

    /**
     * Unwraps the DEK with the KEK derived from {@code masterPassword} and the stored KDF metadata.
     *
     * @throws javax.crypto.AEADBadTagException if the password is wrong or the wrapped DEK, its IV,
     *         or the {@code userId} AAD was tampered with
     */
    public static byte[] unwrapDek(char[] masterPassword, WrappedDek wrapped, long userId)
            throws GeneralSecurityException {
        Objects.requireNonNull(masterPassword, "masterPassword");
        Objects.requireNonNull(wrapped, "wrapped");

        byte[] kek = deriveKek(masterPassword, wrapped.kdfSalt(), wrapped.params());
        try {
            return gcm(Cipher.DECRYPT_MODE, kek, wrapped.iv(), userAad(userId),
                    wrapped.encryptedDek());
        } finally {
            wipe(kek);
        }
    }

    /**
     * Re-wraps an existing DEK under a KEK derived from {@code newPassword} (fresh salt and IV).
     *
     * <p>This is the whole master-password change: vault entries stay encrypted under the unchanged
     * DEK, so no entry is touched. The unwrapped DEK used in between is zeroed before returning.
     * The new wrap always uses {@link Argon2Params#DEFAULT}, so a password change also upgrades a
     * vault that still carries older, weaker stored parameters.
     *
     * @throws javax.crypto.AEADBadTagException if {@code oldPassword} cannot unwrap
     *         {@code current}
     */
    public static WrappedDek changeMasterPassword(char[] oldPassword, char[] newPassword,
            WrappedDek current, long userId) throws GeneralSecurityException {
        byte[] dek = unwrapDek(oldPassword, current, userId);
        try {
            return wrapDek(dek, newPassword, userId, Argon2Params.DEFAULT);
        } finally {
            wipe(dek);
        }
    }

    // --- Vault field encryption ------------------------------------------------------------

    /**
     * Encrypts one vault field.
     *
     * <p>AAD is mandatory and domain-separated (docs/CRYPTO_DESIGN.md Decision 1):
     * {@code morgana:v1:entry:<entryId>|<fieldLabel>}. The entry id stops cross-row swaps; the
     * fixed field label stops a ciphertext being moved between columns of the same row; the
     * versioned prefix stops cross-protocol reuse.
     *
     * @param entryId id of the row that will store this ciphertext (never {@code null})
     * @param fieldLabel the target column, e.g. {@code password_enc}
     * @return ciphertext plus its own fresh 12-byte IV
     */
    public static EncryptedPayload encrypt(byte[] dek, byte[] plaintext, long entryId,
            String fieldLabel) throws GeneralSecurityException {
        Objects.requireNonNull(dek, "dek");
        Objects.requireNonNull(plaintext, "plaintext");
        if (dek.length != DEK_LENGTH) {
            throw new IllegalArgumentException(
                    "dek must be exactly " + DEK_LENGTH + " bytes");
        }

        byte[] iv = randomBytes(IV_LENGTH);
        byte[] ciphertext = gcm(Cipher.ENCRYPT_MODE, dek, iv, entryAad(entryId, fieldLabel),
                plaintext);
        return new EncryptedPayload(ciphertext, iv);
    }

    /**
     * Decrypts one vault field.
     *
     * @throws javax.crypto.AEADBadTagException on any ciphertext, IV, entry id, or field-label
     *         mismatch
     */
    public static byte[] decrypt(byte[] dek, byte[] ciphertext, byte[] iv, long entryId,
            String fieldLabel) throws GeneralSecurityException {
        Objects.requireNonNull(dek, "dek");
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(iv, "iv");
        if (dek.length != DEK_LENGTH) {
            throw new IllegalArgumentException(
                    "dek must be exactly " + DEK_LENGTH + " bytes");
        }
        return gcm(Cipher.DECRYPT_MODE, dek, iv, entryAad(entryId, fieldLabel), ciphertext);
    }

    // --- Generic authenticated encryption (backup files, #19) ------------------------------

    /**
     * Encrypts arbitrary bytes under a 256-bit key with a caller-supplied 12-byte IV and AAD.
     *
     * <p>Used by the encrypted backup format: the file header (format version, Argon2 parameters,
     * salt and IV) is passed as AAD, so any header tampering fails authentication together with the
     * ciphertext. Caller owns the IV; it must be random and unique for the key.
     *
     * @param key 32-byte key (e.g. derived from the master password with Argon2id)
     * @param plaintext bytes to protect
     * @param iv 12-byte random IV
     * @param aad additional authenticated data bound to this ciphertext
     * @return ciphertext with the 128-bit GCM tag appended
     */
    public static byte[] encryptWithAad(byte[] key, byte[] plaintext, byte[] iv, byte[] aad)
            throws GeneralSecurityException {
        requireKeyAndIv(key, iv);
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(aad, "aad");
        return gcm(Cipher.ENCRYPT_MODE, key, iv, aad, plaintext);
    }

    /**
     * Decrypts bytes produced by {@link #encryptWithAad(byte[], byte[], byte[], byte[])}.
     *
     * @throws javax.crypto.AEADBadTagException on any key, IV, ciphertext or AAD mismatch
     */
    public static byte[] decryptWithAad(byte[] key, byte[] ciphertext, byte[] iv, byte[] aad)
            throws GeneralSecurityException {
        requireKeyAndIv(key, iv);
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(aad, "aad");
        return gcm(Cipher.DECRYPT_MODE, key, iv, aad, ciphertext);
    }

    private static void requireKeyAndIv(byte[] key, byte[] iv) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(iv, "iv");
        if (key.length != DEK_LENGTH) {
            throw new IllegalArgumentException(
                    "key must be exactly " + DEK_LENGTH + " bytes");
        }
        if (iv.length != IV_LENGTH) {
            throw new IllegalArgumentException(
                    "iv must be exactly " + IV_LENGTH + " bytes");
        }
    }

    // --- AAD helpers -----------------------------------------------------------------------

    /** AAD for a vault field: {@code morgana:v1:entry:<entryId>|<fieldLabel>} as UTF-8. */
    public static byte[] entryAad(long entryId, String fieldLabel) {
        if (fieldLabel == null || fieldLabel.isBlank()) {
            throw new IllegalArgumentException("fieldLabel must not be blank");
        }
        return (AAD_PREFIX + "entry:" + entryId + AAD_SEPARATOR + fieldLabel)
                .getBytes(StandardCharsets.UTF_8);
    }

    /** AAD for DEK wrapping: {@code morgana:v1:dek:<userId>} as UTF-8. */
    public static byte[] userAad(long userId) {
        return (AAD_PREFIX + "dek:" + userId).getBytes(StandardCharsets.UTF_8);
    }

    // --- Memory hygiene --------------------------------------------------------------------

    /** Overwrites a byte buffer with zeros; null-safe. */
    public static void wipe(byte[] buffer) {
        if (buffer != null) {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    /** Overwrites a char buffer with NUL characters; null-safe. */
    public static void wipe(char[] buffer) {
        if (buffer != null) {
            Arrays.fill(buffer, '\0');
        }
    }

    // --- Internals -------------------------------------------------------------------------

    private static byte[] gcm(int mode, byte[] key, byte[] iv, byte[] aad, byte[] input)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, new SecretKeySpec(key, KEY_ALGORITHM),
                new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(aad);
        return cipher.doFinal(input);
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        SECURE_RANDOM.nextBytes(bytes);
        return bytes;
    }
}
