package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class VaultCryptoServiceTests {

    private final VaultCryptoService vault = new VaultCryptoService();

    private final byte[] data =
            "APP_POLI_V2_PRUEBA".getBytes(StandardCharsets.UTF_8);

    @Test
    void encryptAndDecrypt() throws Exception {

        SecretKey key = vault.generateKey();

        byte[] encrypted = vault.encrypt(data, key);
        byte[] decrypted = vault.decrypt(encrypted, key);

        assertFalse(Arrays.equals(data, encrypted));
        assertArrayEquals(data, decrypted);
    }

    @Test
    void rejectIncorrectKey() throws Exception {

        SecretKey key = vault.generateKey();
        SecretKey incorrectKey = vault.generateKey();

        byte[] encrypted = vault.encrypt(data, key);

        assertThrows(
                GeneralSecurityException.class,
                () -> vault.decrypt(encrypted, incorrectKey)
        );
    }

    @Test
    void rejectModifiedData() throws Exception {

        SecretKey key = vault.generateKey();

        byte[] encrypted = vault.encrypt(data, key);

        encrypted[encrypted.length - 1] ^= 1;

        assertThrows(
                GeneralSecurityException.class,
                () -> vault.decrypt(encrypted, key)
        );
    }

    @Test
    void generateDifferentCiphertexts() throws Exception {

        SecretKey key = vault.generateKey();

        byte[] first = vault.encrypt(data, key);
        byte[] second = vault.encrypt(data, key);

        assertFalse(Arrays.equals(first, second));
    }
}