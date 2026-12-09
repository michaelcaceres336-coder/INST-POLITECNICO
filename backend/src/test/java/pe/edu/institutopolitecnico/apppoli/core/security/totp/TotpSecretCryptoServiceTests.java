
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;

import java.security.SecureRandom;

import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class TotpSecretCryptoServiceTests {

    private final TotpSecretCryptoService service =
            new TotpSecretCryptoService();

    private final TotpService totpService =
            new TotpService();

    private final byte[] key =
            generateTestKey();

    private final byte[] secret =
            totpService.generateSecret();

    private final UUID installationId =
            UUID.randomUUID();

    private final UUID authenticatorId =
            UUID.randomUUID();

    private final TotpSecretCryptoService.Context context =
            new TotpSecretCryptoService.Context(

                installationId,

                authenticatorId,

                10L,

                1
            );


    private static byte[] generateTestKey() {

        byte[] result = new byte[32];

        new SecureRandom().nextBytes(result);

        return result;
    }


    @AfterEach
    void clearTestSecrets() {

        Arrays.fill(
            key,
            (byte) 0
        );

        Arrays.fill(
            secret,
            (byte) 0
        );
    }


    private TotpSecretCryptoService.EncryptedSecret encrypt()
            throws Exception {

        return service.encrypt(
            context,
            key,
            secret
        );
    }


    // =====================================================
    // 1. CIFRAR Y DESCIFRAR CORRECTAMENTE
    // =====================================================

    @Test
    void encryptAndDecryptSecret()
            throws Exception {

        var encrypted = encrypt();

        assertEquals(
            12,
            encrypted.nonce().length
        );

        assertEquals(
            36,
            encrypted.ciphertext().length
        );

        byte[] decrypted =
                service.decrypt(
                    context,
                    key,
                    encrypted
                );

        try {

            assertArrayEquals(
                secret,
                decrypted
            );

        } finally {

            Arrays.fill(
                decrypted,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 2. NONCE ALEATORIO EN CADA CIFRADO
    // =====================================================

    @Test
    void generateDifferentNonces()
            throws Exception {

        var first = encrypt();

        var second = encrypt();

        assertFalse(

            Arrays.equals(
                first.nonce(),
                second.nonce()
            )
        );

        assertFalse(

            Arrays.equals(
                first.ciphertext(),
                second.ciphertext()
            )
        );
    }


    // =====================================================
    // 3. RECHAZAR CLAVE AES INCORRECTA
    // =====================================================

    @Test
    void rejectWrongKey()
            throws Exception {

        var encrypted = encrypt();

        byte[] wrongKey = key.clone();

        wrongKey[0] ^= 1;

        try {

            assertThrows(

                AEADBadTagException.class,

                () -> service.decrypt(

                    context,

                    wrongKey,

                    encrypted
                )
            );

        } finally {

            Arrays.fill(
                wrongKey,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 4. DETECTAR ALTERACION DEL CIFRADO
    // =====================================================

    @Test
    void rejectModifiedCiphertext()
            throws Exception {

        var encrypted = encrypt();

        byte[] modified =
                encrypted.ciphertext();

        modified[0] ^= 1;

        var altered =
                new TotpSecretCryptoService.EncryptedSecret(

                    encrypted.nonce(),

                    modified
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                context,

                key,

                altered
            )
        );
    }


    // =====================================================
    // 5. DETECTAR ALTERACION DEL NONCE
    // =====================================================

    @Test
    void rejectModifiedNonce()
            throws Exception {

        var encrypted = encrypt();

        byte[] modified =
                encrypted.nonce();

        modified[0] ^= 1;

        var altered =
                new TotpSecretCryptoService.EncryptedSecret(

                    modified,

                    encrypted.ciphertext()
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                context,

                key,

                altered
            )
        );
    }


    // =====================================================
    // 6. RECHAZAR SECRETO DE OTRO USUARIO
    // =====================================================

    @Test
    void rejectDifferentUser()
            throws Exception {

        var encrypted = encrypt();

        var otherContext =
                new TotpSecretCryptoService.Context(

                    installationId,

                    authenticatorId,

                    20L,

                    1
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                otherContext,

                key,

                encrypted
            )
        );
    }


    // =====================================================
    // 7. RECHAZAR OTRO AUTENTICADOR
    // =====================================================

    @Test
    void rejectDifferentAuthenticator()
            throws Exception {

        var encrypted = encrypt();

        var otherContext =
                new TotpSecretCryptoService.Context(

                    installationId,

                    UUID.randomUUID(),

                    10L,

                    1
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                otherContext,

                key,

                encrypted
            )
        );
    }


    // =====================================================
    // 8. RECHAZAR OTRA INSTALACION
    // =====================================================

    @Test
    void rejectDifferentInstallation()
            throws Exception {

        var encrypted = encrypt();

        var otherContext =
                new TotpSecretCryptoService.Context(

                    UUID.randomUUID(),

                    authenticatorId,

                    10L,

                    1
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                otherContext,

                key,

                encrypted
            )
        );
    }


    // =====================================================
    // 9. RECHAZAR OTRA VERSION DE CLAVE
    // =====================================================

    @Test
    void rejectDifferentKeyVersion()
            throws Exception {

        var encrypted = encrypt();

        var otherContext =
                new TotpSecretCryptoService.Context(

                    installationId,

                    authenticatorId,

                    10L,

                    2
                );

        assertThrows(

            AEADBadTagException.class,

            () -> service.decrypt(

                otherContext,

                key,

                encrypted
            )
        );
    }


    // =====================================================
    // 10. RECHAZAR LONGITUDES DE CLAVE INCORRECTAS
    // =====================================================

    @Test
    void rejectInvalidAesKeys()
            throws Exception {

        var encrypted = encrypt();

        for (byte[] invalidKey : new byte[][] {

                null,

                new byte[0],

                new byte[16],

                new byte[24],

                new byte[31],

                new byte[33]

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.encrypt(

                    context,

                    invalidKey,

                    secret
                )
            );

            assertThrows(

                IllegalArgumentException.class,

                () -> service.decrypt(

                    context,

                    invalidKey,

                    encrypted
                )
            );
        }
    }


    // =====================================================
    // 11. RECHAZAR SECRETOS TOTP INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidTotpSecrets() {

        for (byte[] invalidSecret : new byte[][] {

                null,

                new byte[0],

                new byte[19],

                new byte[21],

                new byte[32]

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.encrypt(

                    context,

                    key,

                    invalidSecret
                )
            );
        }
    }


    // =====================================================
    // 12. RECHAZAR FORMATOS CIFRADOS INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidEncryptedSecret() {

        for (byte[] invalidNonce : new byte[][] {

                null,

                new byte[0],

                new byte[11],

                new byte[13]

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () ->
                    new TotpSecretCryptoService.EncryptedSecret(

                        invalidNonce,

                        new byte[36]
                    )
            );
        }

        for (byte[] invalidCiphertext : new byte[][] {

                null,

                new byte[0],

                new byte[20],

                new byte[35],

                new byte[37]

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () ->
                    new TotpSecretCryptoService.EncryptedSecret(

                        new byte[12],

                        invalidCiphertext
                    )
            );
        }
    }


    // =====================================================
    // 13. PROTEGER COPIAS INTERNAS
    // =====================================================

    @Test
    void protectInternalArrays() {

        byte[] nonce = new byte[12];

        byte[] ciphertext = new byte[36];

        var encrypted =
                new TotpSecretCryptoService.EncryptedSecret(

                    nonce,

                    ciphertext
                );

        // Alterar arreglos originales.

        nonce[0] = 1;

        ciphertext[0] = 1;

        assertEquals(
            0,
            encrypted.nonce()[0]
        );

        assertEquals(
            0,
            encrypted.ciphertext()[0]
        );

        // Alterar arreglos devueltos.

        byte[] returnedNonce =
                encrypted.nonce();

        byte[] returnedCiphertext =
                encrypted.ciphertext();

        returnedNonce[0] = 2;

        returnedCiphertext[0] = 2;

        assertEquals(
            0,
            encrypted.nonce()[0]
        );

        assertEquals(
            0,
            encrypted.ciphertext()[0]
        );
    }


    // =====================================================
    // 14. RECHAZAR CONTEXTOS INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidContext() {

        assertThrows(

            IllegalArgumentException.class,

            () -> new TotpSecretCryptoService.Context(

                null,

                authenticatorId,

                10L,

                1
            )
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> new TotpSecretCryptoService.Context(

                installationId,

                null,

                10L,

                1
            )
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> new TotpSecretCryptoService.Context(

                installationId,

                authenticatorId,

                0L,

                1
            )
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> new TotpSecretCryptoService.Context(

                installationId,

                authenticatorId,

                10L,

                0
            )
        );
    }


    // =====================================================
    // 15. PROTEGER REPRESENTACION EN LOGS
    // =====================================================

    @Test
    void protectEncryptedSecretInLogs()
            throws Exception {

        var encrypted = encrypt();

        assertEquals(

            "EncryptedSecret[PROTEGIDO]",

            encrypted.toString()
        );
    }
}
