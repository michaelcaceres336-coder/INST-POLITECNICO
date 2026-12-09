
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

@Service
public final class TotpSecretCryptoService {

    // =====================================================
    // 1. PARAMETROS CRIPTOGRAFICOS
    // =====================================================

    public static final int KEY_LENGTH = 32;

    public static final int NONCE_LENGTH = 12;

    public static final int TAG_LENGTH_BITS = 128;

    public static final int CIPHERTEXT_LENGTH = 36;

    private static final String TRANSFORMATION =
            "AES/GCM/NoPadding";

    private static final String KEY_ALGORITHM =
            "AES";

    private static final byte[] AAD_DOMAIN =
            "APP_POLI:TOTP:AES256GCM:v1"
                .getBytes(StandardCharsets.US_ASCII);

    private final SecureRandom random =
            new SecureRandom();


    // =====================================================
    // 2. CIFRAR SECRETO TOTP
    // =====================================================

    public EncryptedSecret encrypt(
            Context context,
            byte[] key,
            byte[] secret)
            throws GeneralSecurityException {

        Objects.requireNonNull(context);

        requireLength(
            key,
            KEY_LENGTH,
            "Clave AES incorrecta"
        );

        requireLength(
            secret,
            TotpService.SECRET_LENGTH,
            "Secreto TOTP incorrecto"
        );

        byte[] nonce =
                new byte[NONCE_LENGTH];

        random.nextBytes(nonce);

        Cipher cipher =
                Cipher.getInstance(
                    TRANSFORMATION
                );

        cipher.init(

            Cipher.ENCRYPT_MODE,

            new SecretKeySpec(
                key,
                KEY_ALGORITHM
            ),

            new GCMParameterSpec(
                TAG_LENGTH_BITS,
                nonce
            )
        );

        cipher.updateAAD(
            buildAad(context)
        );

        byte[] ciphertext =
                cipher.doFinal(secret);

        try {

            return new EncryptedSecret(
                nonce,
                ciphertext
            );

        } finally {

            Arrays.fill(
                ciphertext,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 3. DESCIFRAR SECRETO TOTP
    // =====================================================

    public byte[] decrypt(
            Context context,
            byte[] key,
            EncryptedSecret encrypted)
            throws GeneralSecurityException {

        Objects.requireNonNull(context);

        Objects.requireNonNull(encrypted);

        requireLength(
            key,
            KEY_LENGTH,
            "Clave AES incorrecta"
        );

        Cipher cipher =
                Cipher.getInstance(
                    TRANSFORMATION
                );

        cipher.init(

            Cipher.DECRYPT_MODE,

            new SecretKeySpec(
                key,
                KEY_ALGORITHM
            ),

            new GCMParameterSpec(
                TAG_LENGTH_BITS,
                encrypted.nonce()
            )
        );

        cipher.updateAAD(
            buildAad(context)
        );

        // Si el secreto, nonce, clave o contexto
        // fueron alterados, GCM rechazara la operacion.

        byte[] secret =
                cipher.doFinal(
                    encrypted.ciphertext()
                );

        if (secret.length !=
                TotpService.SECRET_LENGTH) {

            Arrays.fill(
                secret,
                (byte) 0
            );

            throw new GeneralSecurityException(
                "Longitud de secreto descifrado incorrecta"
            );
        }

        return secret;
    }


    // =====================================================
    // 4. CONSTRUIR DATOS AUTENTICADOS AAD
    //
    // Vincula el cifrado con:
    //
    // - Instalacion.
    // - Autenticador.
    // - Usuario.
    // - Version de clave.
    // =====================================================

    private byte[] buildAad(Context context) {

        ByteBuffer buffer =
                ByteBuffer.allocate(

                    AAD_DOMAIN.length

                    + 16

                    + 16

                    + Long.BYTES

                    + Integer.BYTES
                );

        buffer.put(AAD_DOMAIN);

        putUuid(
            buffer,
            context.installationId()
        );

        putUuid(
            buffer,
            context.authenticatorId()
        );

        buffer.putLong(
            context.userId()
        );

        buffer.putInt(
            context.keyVersion()
        );

        return buffer.array();
    }


    // =====================================================
    // 5. CODIFICAR UUID
    // =====================================================

    private void putUuid(
            ByteBuffer buffer,
            UUID value) {

        buffer.putLong(
            value.getMostSignificantBits()
        );

        buffer.putLong(
            value.getLeastSignificantBits()
        );
    }


    // =====================================================
    // 6. VALIDAR LONGITUDES
    // =====================================================

    private static void requireLength(
            byte[] value,
            int expectedLength,
            String message) {

        if (value == null
                || value.length != expectedLength) {

            throw new IllegalArgumentException(
                message
            );
        }
    }


    // =====================================================
    // 7. CONTEXTO CRIPTOGRAFICO
    // =====================================================

    public record Context(

        UUID installationId,

        UUID authenticatorId,

        long userId,

        int keyVersion

    ) {

        public Context {

            if (installationId == null

                    || authenticatorId == null

                    || userId <= 0

                    || keyVersion <= 0) {

                throw new IllegalArgumentException(
                    "Contexto criptografico incorrecto"
                );
            }
        }
    }


    // =====================================================
    // 8. RESULTADO DEL CIFRADO
    //
    // No contiene el secreto original.
    // Utiliza copias defensivas.
    // =====================================================

    public static final class EncryptedSecret {

        private final byte[] nonce;

        private final byte[] ciphertext;

        public EncryptedSecret(
                byte[] nonce,
                byte[] ciphertext) {

            requireLength(
                nonce,
                NONCE_LENGTH,
                "Nonce incorrecto"
            );

            requireLength(
                ciphertext,
                CIPHERTEXT_LENGTH,
                "Secreto cifrado incorrecto"
            );

            this.nonce =
                    nonce.clone();

            this.ciphertext =
                    ciphertext.clone();
        }

        public byte[] nonce() {

            return nonce.clone();
        }

        public byte[] ciphertext() {

            return ciphertext.clone();
        }

        @Override
        public String toString() {

            return "EncryptedSecret[PROTEGIDO]";
        }
    }
}
