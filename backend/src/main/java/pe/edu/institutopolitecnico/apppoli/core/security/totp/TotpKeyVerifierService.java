
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import java.util.Arrays;
import java.util.UUID;

public final class TotpKeyVerifierService {

    // =====================================================
    // 1. PARAMETROS DEL ESQUEMA CRIPTOGRAFICO
    //
    // No modificar estas constantes una vez registrada
    // una identidad persistente con este esquema.
    // =====================================================

    public static final String SCHEME =
            "HMAC_SHA256_V1";

    public static final int VERIFIER_LENGTH = 32;

    private static final int KEY_LENGTH = 32;

    private static final String HMAC =
            "HmacSHA256";

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);


    // =====================================================
    // 2. SEPARACION DE DOMINIOS
    // =====================================================

    private static final byte[] HKDF_SALT =

            "APP_POLI:TOTP:KEY_ID:HKDF:V1"
                .getBytes(StandardCharsets.US_ASCII);


    private static final byte[] HKDF_INFO =

            "APP_POLI:TOTP:KEY_ID:VERIFIER_KEY:V1"
                .getBytes(StandardCharsets.US_ASCII);


    private static final byte[] VERIFIER_DOMAIN =

            "APP_POLI:TOTP:KEY_ID:VERIFIER:V1"
                .getBytes(StandardCharsets.US_ASCII);


    // =====================================================
    // 3. GENERAR VERIFICADOR
    //
    // HKDF-SHA256:
    //
    // Extract: HMAC(salt, clave original)
    //
    // Expand: HMAC(PRK, info || 0x01)
    //
    // Verificador:
    // HMAC(subclave, dominio || UUID || version)
    //
    // El resultado pertenece al llamador.
    // La clave recibida no se modifica.
    // =====================================================

    public byte[] createVerifier(

            UUID installationId,

            int keyVersion,

            byte[] key

    ) throws GeneralSecurityException {

        validateInputs(
                installationId,
                keyVersion,
                key
        );

        byte[] prk = null;

        byte[] verifierKey = null;

        try {

            // HKDF Extract.

            prk = hmac(
                    HKDF_SALT,
                    key
            );

            // HKDF Expand: un bloque de 32 bytes.

            byte[] expandInput =
                    ByteBuffer.allocate(
                        HKDF_INFO.length + 1
                    )

                    .put(HKDF_INFO)

                    .put((byte) 1)

                    .array();

            verifierKey = hmac(
                    prk,
                    expandInput
            );

            // Contexto binario estable.

            byte[] context =
                    ByteBuffer.allocate(

                        VERIFIER_DOMAIN.length

                        + 16

                        + Integer.BYTES
                    )

                    .order(ByteOrder.BIG_ENDIAN)

                    .put(VERIFIER_DOMAIN)

                    .putLong(
                        installationId
                            .getMostSignificantBits()
                    )

                    .putLong(
                        installationId
                            .getLeastSignificantBits()
                    )

                    .putInt(keyVersion)

                    .array();

            return hmac(
                    verifierKey,
                    context
            );

        } finally {

            clear(prk);

            clear(verifierKey);
        }
    }


    // =====================================================
    // 4. VERIFICAR IDENTIDAD CRIPTOGRAFICA
    //
    // No compara mediante cadenas hexadecimales.
    // Utiliza una comparacion criptografica de bytes.
    // =====================================================

    public boolean matches(

            UUID installationId,

            int keyVersion,

            byte[] key,

            byte[] expectedVerifier

    ) throws GeneralSecurityException {

        validateInputs(
                installationId,
                keyVersion,
                key
        );

        if (expectedVerifier == null

                || expectedVerifier.length
                    != VERIFIER_LENGTH) {

            return false;
        }

        byte[] actual = createVerifier(

                installationId,

                keyVersion,

                key
        );

        try {

            return MessageDigest.isEqual(

                    actual,

                    expectedVerifier
            );

        } finally {

            clear(actual);
        }
    }


    // =====================================================
    // 5. OPERACION HMAC-SHA256
    //
    // Se crea una instancia independiente en cada uso.
    // No se conserva estado criptografico compartido.
    // =====================================================

    private static byte[] hmac(

            byte[] key,

            byte[] message

    ) throws GeneralSecurityException {

        Mac mac =
                Mac.getInstance(HMAC);

        mac.init(
                new SecretKeySpec(
                    key,
                    HMAC
                )
        );

        return mac.doFinal(message);
    }


    // =====================================================
    // 6. VALIDACION DE PARAMETROS
    // =====================================================

    private static void validateInputs(

            UUID installationId,

            int keyVersion,

            byte[] key

    ) {

        if (installationId == null

                || ZERO_UUID.equals(installationId)

                || keyVersion <= 0) {

            throw new IllegalArgumentException(
                "Contexto de clave TOTP incorrecto"
            );
        }

        if (key == null

                || key.length != KEY_LENGTH) {

            throw new IllegalArgumentException(
                "Longitud de clave TOTP incorrecta"
            );
        }
    }


    // =====================================================
    // 7. LIMPIEZA DE ARREGLOS TEMPORALES
    // =====================================================

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(
                value,
                (byte) 0
            );
        }
    }
}
