package com.morgana.service.crypto;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;

/** Covers every acceptance criterion of the CryptoService issue. */
class CryptoServiceTest {

    private static final String USER_ID = "1";
    private static final String ENTRY_ID = "42";
    private static final String FIELD = "password_enc";

    @Test
    void roundTripReturnsExactPlaintext() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "correct horse battery staple".getBytes(UTF_8);

        EncryptedPayload payload = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);
        byte[] decrypted = CryptoService.decrypt(dek, payload.ciphertext(), payload.iv(),
                ENTRY_ID, FIELD);

        assertArrayEquals(plaintext, decrypted);
        assertFalse(Arrays.equals(plaintext, payload.ciphertext()), "ciphertext must not equal plaintext");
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
                payload.ciphertext(), payload.iv(), "999", FIELD));
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                payload.ciphertext(), payload.iv(), ENTRY_ID, "username_enc"));
        // 3-argument overload binds AAD = entryId only.
        EncryptedPayload plainAad = CryptoService.encrypt(dek, "secret".getBytes(UTF_8), ENTRY_ID);
        assertThrows(AEADBadTagException.class, () -> CryptoService.decrypt(dek,
                plainAad.ciphertext(), plainAad.iv(), "999"));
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
                () -> CryptoService.unwrapDek(correctPassword, wrapped, "2"));
    }

    @Test
    void masterPasswordChangeRewrapsDekWithoutTouchingEntries() throws Exception {
        byte[] dek = CryptoService.generateDek();
        byte[] plaintext = "entry survives password change".getBytes(UTF_8);
        EncryptedPayload entry = CryptoService.encrypt(dek, plaintext, ENTRY_ID, FIELD);
        char[] oldPassword = "old master password".toCharArray();
        char[] newPassword = "new master password".toCharArray();

        WrappedDek before = CryptoService.wrapDek(dek, oldPassword, USER_ID);
        WrappedDek after = CryptoService.changeMasterPassword(oldPassword, newPassword, before,
                USER_ID);

        assertFalse(Arrays.equals(before.kdfSalt(), after.kdfSalt()), "fresh salt expected");
        assertFalse(Arrays.equals(before.iv(), after.iv()), "fresh IV expected");

        byte[] dekAfter = CryptoService.unwrapDek(newPassword, after, USER_ID);
        assertArrayEquals(dek, dekAfter);
        assertArrayEquals(plaintext, CryptoService.decrypt(dekAfter, entry.ciphertext(),
                entry.iv(), ENTRY_ID, FIELD));
        assertThrows(AEADBadTagException.class,
                () -> CryptoService.unwrapDek(oldPassword, after, USER_ID));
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
}
