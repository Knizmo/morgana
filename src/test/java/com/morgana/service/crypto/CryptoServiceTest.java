package com.morgana.service.crypto;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** Covers every acceptance criterion of the CryptoService issue (#4, #32). */
class CryptoServiceTest {

    private static final long USER_ID = 1L;
    private static final long ENTRY_ID = 42L;
    private static final String FIELD = "password_enc";

    @Test
    void roundTripReturnsExactPlaintext() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "correct horse battery staple".getBytes(UTF_8);

        EncryptedPayload payload = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);
        byte[] decrypted = CryptoService.decrypt(dek, payload.ciphertext(), payload.iv(),
                ENTRY_ID, FIELD);

        assertArrayEquals(plaintext, decrypted);
        assertFalse(Arrays.equals(plaintext, payload.ciphertext()),
                "ciphertext must not equal plaintext");
        assertEquals(12, payload.iv().length);
    }

    @Test
    void encryptingSameInputTwiceUsesFreshIvAndProducesDifferentCiphertext() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "same plaintext".getBytes(UTF_8);

        EncryptedPayload first = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);
        EncryptedPayload second = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);

        assertFalse(Arrays.equals(first.iv(), second.iv()), "every ciphertext needs its own IV");
        assertFalse(Arrays.equals(first.ciphertext(), second.ciphertext()));
        assertEquals(12, first.iv().length);
        assertEquals(12, second.iv().length);
    }

    @Test
    void tamperedCiphertextFailsAuthentication() throws Exception {
        byte[] dek = CryptoService.generateDek();
        EncryptedPayload payload = CryptoService.encrypt(dek, "secret".getBytes(UTF_8),
                ENTRY_ID, FIELD);
        byte[] tampered = payload.ciphertext();
        tampered[0] ^= 0x01;

        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decrypt(dek, tampered, payload.iv(), ENTRY_ID, FIELD));
    }

    @Test
    void tamperedIvFailsAuthentication() throws Exception {
        byte[] dek = CryptoService.generateDek();
        EncryptedPayload payload = CryptoService.encrypt(dek, "secret".getBytes(UTF_8),
                ENTRY_ID, FIELD);
        byte[] tamperedIv = payload.iv();
        tamperedIv[0] ^= 0x01;

        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decrypt(dek, payload.ciphertext(), tamperedIv, ENTRY_ID, FIELD));
    }

    @Test
    void mismatchedEntryIdOrFieldLabelFailsAuthentication() throws Exception {
        byte[] dek = CryptoService.generateDek();
        EncryptedPayload payload = CryptoService.encrypt(dek, "secret".getBytes(UTF_8),
                ENTRY_ID, FIELD);

        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), ENTRY_ID + 1, FIELD));
        // Within-row swap: the password ciphertext pasted over the username column.
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), ENTRY_ID, "username_enc"));
        // Notes column swap likewise.
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), ENTRY_ID, "notes_enc"));
    }

    @Test
    void aadFormatMatchesTheDocumentedContract() {
        assertEquals("morgana:v1:entry:42|password_enc",
                new String(CryptoService.entryAad(42L, "password_enc"), UTF_8));
        assertEquals("morgana:v1:dek:7", new String(CryptoService.userAad(7L), UTF_8));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.entryAad(42L, null));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.entryAad(42L, " "));
    }

    @Test
    void legacyUnprefixedAadIsRejected() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "legacy".getBytes(UTF_8);
        // Simulates a ciphertext produced by the pre-#32 format (AAD = bare entry id).
        byte[] iv = new byte[12];
        Arrays.fill(iv, (byte) 5);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dek, "AES"),
                new GCMParameterSpec(128, iv));
        cipher.updateAAD(String.valueOf(ENTRY_ID).getBytes(UTF_8));
        byte[] legacy = cipher.doFinal(plaintext);

        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decrypt(dek, legacy, iv, ENTRY_ID, FIELD));
    }

    @Test
    void wrappedDekRoundTripsAndWrongPasswordFailsUnwrap() throws Exception {
        byte[] dek = CryptoService.generateDek();
        char[] correctPassword = "correct master password".toCharArray();
        char[] wrongPassword = "wrong master password".toCharArray();

        WrappedDek wrapped = CryptoService.wrapDek(dek, correctPassword, USER_ID);

        assertEquals(12, wrapped.iv().length);
        assertEquals(16, wrapped.kdfSalt().length);
        assertArrayEquals(dek, CryptoService.unwrapDek(correctPassword, wrapped, USER_ID));
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.unwrapDek(wrongPassword, wrapped, USER_ID));
        // Same password, wrong user AAD -> also fails.
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.unwrapDek(correctPassword, wrapped, USER_ID + 1));
    }

    @Test
    void masterPasswordChangeRewrapsDekAndUpgradesParameters() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "entry survives password change".getBytes(UTF_8);
        EncryptedPayload entry = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);
        char[] oldPassword = "old master password".toCharArray();
        char[] newPassword = "new master password".toCharArray();
        Argon2Params weak = new Argon2Params(8192, 1, 1, 32);

        WrappedDek before = CryptoService.wrapDek(dek, oldPassword, USER_ID, weak);
        assertEquals(weak, before.params());
        WrappedDek after = CryptoService.changeMasterPassword(oldPassword, newPassword, before,
                USER_ID);

        assertFalse(Arrays.equals(before.kdfSalt(), after.kdfSalt()), "fresh salt expected");
        assertFalse(Arrays.equals(before.iv(), after.iv()), "fresh IV expected");
        assertEquals(Argon2Params.DEFAULT, after.params(),
                "password change must upgrade stored parameters");

        byte[] dekAfter = CryptoService.unwrapDek(newPassword, after, USER_ID);
        assertArrayEquals(dek, dekAfter);
        assertArrayEquals(plaintext, CryptoService.decrypt(dekAfter, entry.ciphertext(),
                entry.iv(), ENTRY_ID, FIELD));
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.unwrapDek(oldPassword, after, USER_ID));
    }

    @Test
    void wrappedDekLengthMustBeExactlyFortyEightBytes() {
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        assertDoesNotThrow(() -> new WrappedDek(new byte[48], iv, salt, Argon2Params.DEFAULT));
        assertThrows(IllegalArgumentException.class,
                () -> new WrappedDek(new byte[47], iv, salt, Argon2Params.DEFAULT));
        assertThrows(IllegalArgumentException.class,
                () -> new WrappedDek(new byte[49], iv, salt, Argon2Params.DEFAULT));
        assertThrows(IllegalArgumentException.class,
                () -> new WrappedDek(new byte[32], iv, salt, Argon2Params.DEFAULT));
    }

    @Test
    void storedArgon2ParamsRoundTripAndRejectBadValues() {
        Argon2Params params = new Argon2Params(131072, 4, 2, 32);

        assertEquals(params, Argon2Params.fromStorageString(params.toStorageString()));
        assertEquals(Argon2Params.DEFAULT,
                Argon2Params.fromStorageString("v=19,m=65536,t=3,p=1"));
        assertEquals(32, Argon2Params.fromStorageString("v=19,m=65536,t=3,p=1,h=32").hashLength());

        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=16,m=65536,t=3,p=1"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=19,m=999999999,t=3,p=1"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=19,m=65536,t=3,p=1,x=9"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=19,m=65536,t=3"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("v=19,m=abc,t=3,p=1"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString("garbage"));
        assertThrows(IllegalArgumentException.class,
                () -> Argon2Params.fromStorageString(" "));
    }

    @Test
    void wipeOverwritesBuffersWithZeros() {
        byte[] bytes = {1, 2, 3, 4};
        char[] chars = {'s', 'e', 'c', 'r', 'e', 't'};

        CryptoService.wipe(bytes);
        CryptoService.wipe(chars);

        assertArrayEquals(new byte[4], bytes);
        assertArrayEquals(new char[6], chars);
        assertDoesNotThrow(() -> CryptoService.wipe((byte[]) null));
        assertDoesNotThrow(() -> CryptoService.wipe((char[]) null));
    }

    @Test
    void kekDerivationIsDeterministicAndUsesRequestedLength() {
        byte[] salt = new byte[16];
        Arrays.fill(salt, (byte) 7);
        char[] password = "deterministic".toCharArray();

        byte[] first = CryptoService.deriveKek(password, salt, Argon2Params.DEFAULT);
        byte[] second = CryptoService.deriveKek(password, salt, Argon2Params.DEFAULT);
        byte[] otherPassword = CryptoService.deriveKek("other".toCharArray(), salt,
                Argon2Params.DEFAULT);
        Argon2Params lighter = new Argon2Params(8192, 1, 1, 32);
        byte[] lighterParams = CryptoService.deriveKek(password, salt, lighter);

        assertEquals(32, first.length);
        assertArrayEquals(first, second);
        assertFalse(Arrays.equals(first, otherPassword));
        assertFalse(Arrays.equals(first, lighterParams));
    }

    @Test
    void generatedDeksAreRandomAnd256Bit() {
        byte[] first = CryptoService.generateDek();
        byte[] second = CryptoService.generateDek();

        assertEquals(32, first.length);
        assertEquals(32, second.length);
        assertNotEquals(Arrays.toString(first), Arrays.toString(second));
        assertFalse(Arrays.equals(first, second));
    }

    @Test
    void derivedSaltMustBeSixteenBytes() {
        char[] password = "x".toCharArray();
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.deriveKek(password, new byte[8], Argon2Params.DEFAULT));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.deriveKek(password, new byte[17], Argon2Params.DEFAULT));
    }

    @Test
    void fieldCiphertextIsNotValidUnderAnotherDek() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] otherDek = CryptoService.generateDek();
        EncryptedPayload payload = CryptoService.encrypt(dek, "secret".getBytes(UTF_8),
                ENTRY_ID, FIELD);

        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(otherDek,
                payload.ciphertext(), payload.iv(), ENTRY_ID, FIELD));
    }

    @Test
    void serviceDoesNotWipeCallerOwnedBuffers() throws Exception {
        char[] password = "caller owns this".toCharArray();
        char[] copy = password.clone();
        byte[] dek = CryptoService.generateDek();

        WrappedDek wrapped = CryptoService.wrapDek(dek, password, USER_ID);
        CryptoService.unwrapDek(password, wrapped, USER_ID);

        assertArrayEquals(copy, password,
                "the service must not wipe caller-owned arrays; the caller does that");
        assertEquals(32, dek.length, "the caller-owned DEK must survive the calls");
        assertTrue(Arrays.equals(dek, CryptoService.unwrapDek(password, wrapped, USER_ID)));
    }

    @Test
    void unsupportedCipherParametersAreRejectedEarly() {
        byte[] dek = CryptoService.generateDek();
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.encrypt(new byte[16], "x".getBytes(UTF_8), ENTRY_ID, FIELD));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.wrapDek(new byte[16], "x".toCharArray(), USER_ID));
    }

    @Test
    void payloadRejectsWrongIvLength() {
        assertThrows(IllegalArgumentException.class,
                () -> new EncryptedPayload(new byte[16], new byte[11]));
        assertThrows(IllegalArgumentException.class,
                () -> new EncryptedPayload(new byte[0], new byte[12]));
    }

    @Test
    void genericAadEncryptionRoundTripsAndRejectsTampering() throws Exception {
        byte[] key = CryptoService.generateDek();
        byte[] iv = new byte[12];
        Arrays.fill(iv, (byte) 9);
        byte[] aad = "morgana:backup-header".getBytes(UTF_8);
        byte[] plaintext = "backup payload".getBytes(UTF_8);

        byte[] ciphertext = CryptoService.encryptWithAad(key, plaintext, iv, aad);
        assertArrayEquals(plaintext, CryptoService.decryptWithAad(key, ciphertext, iv, aad));

        byte[] otherAad = "morgana:backup-header!".getBytes(UTF_8);
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decryptWithAad(key, ciphertext, iv, otherAad));
        byte[] otherIv = iv.clone();
        otherIv[0] ^= 0x01;
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decryptWithAad(key, ciphertext, otherIv, aad));
        byte[] tampered = ciphertext.clone();
        tampered[0] ^= 0x01;
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.decryptWithAad(key, tampered, iv, aad));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.encryptWithAad(new byte[16], plaintext, iv, aad));
        assertThrows(IllegalArgumentException.class,
                () -> CryptoService.encryptWithAad(key, plaintext, new byte[11], aad));
    }

    /** Sanity: GCM tag bytes constant matches the documented 128-bit tag. */
    @Test
    void tagConstantsMatchSpecification() {
        assertEquals(16, CryptoService.GCM_TAG_BYTES);
        assertEquals(48, CryptoService.WRAPPED_DEK_LENGTH);
    }
}
