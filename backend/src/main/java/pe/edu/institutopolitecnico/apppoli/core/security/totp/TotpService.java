
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

import java.time.Instant;

import java.util.Arrays;
import java.util.OptionalLong;

@Service
public final class TotpService {

    // =====================================================
    // 1. PARAMETROS DEL ESTANDAR TOTP
    // =====================================================

    public static final int SECRET_LENGTH = 20;

    public static final int DIGITS = 6;

    public static final int PERIOD_SECONDS = 30;

    private static final int MODULUS = 1_000_000;

    private static final int WINDOW = 1;

    private static final String ALGORITHM = "HmacSHA1";

    private static final String BASE32_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private final SecureRandom random =
            new SecureRandom();


    // =====================================================
    // 2. GENERAR SECRETO INDIVIDUAL
    // =====================================================

    public byte[] generateSecret() {

        byte[] secret = new byte[SECRET_LENGTH];

        random.nextBytes(secret);

        return secret;
    }


    // =====================================================
    // 3. CONVERTIR SECRETO A BASE32
    //
    // Utilizado posteriormente para generar el QR.
    // Sin espacios ni caracteres de relleno.
    // =====================================================

    public String encodeBase32(byte[] secret) {

        requireSecret(secret);

        StringBuilder encoded =
                new StringBuilder(32);

        int buffer = 0;

        int bits = 0;

        for (byte value : secret) {

            buffer =
                (buffer << 8) | (value & 0xff);

            bits += 8;

            while (bits >= 5) {

                bits -= 5;

                int index =
                    (buffer >>> bits) & 31;

                encoded.append(
                    BASE32_ALPHABET.charAt(index)
                );
            }

            buffer &= (1 << bits) - 1;
        }

        if (bits > 0) {

            int index =
                (buffer << (5 - bits)) & 31;

            encoded.append(
                BASE32_ALPHABET.charAt(index)
            );
        }

        return encoded.toString();
    }


    // =====================================================
    // 4. CALCULAR INTERVALO TEMPORAL
    // =====================================================

    public long intervalAt(Instant instant) {

        if (instant == null
                || instant.getEpochSecond() < 0) {

            throw new IllegalArgumentException(
                "Instante temporal incorrecto"
            );
        }

        return instant.getEpochSecond()
                / PERIOD_SECONDS;
    }


    // =====================================================
    // 5. VERIFICAR CODIGO TOTP
    //
    // Comprueba:
    // - Intervalo anterior.
    // - Intervalo actual.
    // - Intervalo siguiente.
    //
    // Devuelve el intervalo aceptado, no solamente
    // un booleano, para impedir su reutilizacion.
    // =====================================================

    public OptionalLong verify(
            byte[] secret,
            String presentedCode,
            Instant now,
            Long lastAcceptedInterval) {

        requireSecret(secret);

        long currentInterval = intervalAt(now);

        if (lastAcceptedInterval != null
                && lastAcceptedInterval < 0) {

            throw new IllegalArgumentException(
                "Ultimo intervalo incorrecto"
            );
        }

        if (!isValidCodeFormat(presentedCode)) {

            return OptionalLong.empty();
        }

        long lastAccepted =
                lastAcceptedInterval == null
                    ? -1L
                    : lastAcceptedInterval;

        byte[] presented =
                presentedCode.getBytes(
                    StandardCharsets.US_ASCII
                );

        long matchedInterval = -1L;

        boolean matchesConsumedInterval = false;

        try {

            for (int offset = -WINDOW;
                    offset <= WINDOW;
                    offset++) {

                long candidateInterval =
                        currentInterval + offset;

                if (candidateInterval < 0) {

                    continue;
                }

                byte[] expected =
                        calculateCode(
                            secret,
                            candidateInterval
                        );

                try {

                    boolean matches =
                        MessageDigest.isEqual(
                            expected,
                            presented
                        );

                    if (matches) {

                        if (candidateInterval
                                <= lastAccepted) {

                            matchesConsumedInterval =
                                true;

                        } else {

                            matchedInterval =
                                Math.max(
                                    matchedInterval,
                                    candidateInterval
                                );
                        }
                    }

                } finally {

                    Arrays.fill(
                        expected,
                        (byte) 0
                    );
                }
            }

            if (matchesConsumedInterval
                    || matchedInterval < 0) {

                return OptionalLong.empty();
            }

            return OptionalLong.of(
                matchedInterval
            );

        } finally {

            Arrays.fill(
                presented,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 6. FORMATO ESTRICTO DEL CODIGO
    // =====================================================

    private boolean isValidCodeFormat(String code) {

        if (code == null
                || code.length() != DIGITS) {

            return false;
        }

        for (int index = 0;
                index < code.length();
                index++) {

            char value = code.charAt(index);

            if (value < '0' || value > '9') {

                return false;
            }
        }

        return true;
    }


    // =====================================================
    // 7. CALCULAR CODIGO HMAC-SHA1
    //
    // Truncamiento dinamico RFC 4226 / RFC 6238.
    // =====================================================

    private byte[] calculateCode(
            byte[] secret,
            long interval) {

        byte[] movingFactor =
                ByteBuffer.allocate(Long.BYTES)
                    .putLong(interval)
                    .array();

        byte[] digest = null;

        try {

            Mac mac =
                    Mac.getInstance(ALGORITHM);

            mac.init(
                new SecretKeySpec(
                    secret,
                    ALGORITHM
                )
            );

            digest =
                    mac.doFinal(movingFactor);

            int offset =
                    digest[digest.length - 1]
                        & 0x0f;

            int binary =

                ((digest[offset] & 0x7f) << 24)

                | ((digest[offset + 1] & 0xff) << 16)

                | ((digest[offset + 2] & 0xff) << 8)

                | (digest[offset + 3] & 0xff);

            int otp = binary % MODULUS;

            byte[] code = new byte[DIGITS];

            // Conservar los ceros iniciales.

            for (int index = DIGITS - 1;
                    index >= 0;
                    index--) {

                code[index] =
                    (byte) ('0' + otp % 10);

                otp /= 10;
            }

            return code;

        } catch (GeneralSecurityException exception) {

            throw new IllegalStateException(
                "Motor criptografico TOTP no disponible",
                exception
            );

        } finally {

            Arrays.fill(
                movingFactor,
                (byte) 0
            );

            if (digest != null) {

                Arrays.fill(
                    digest,
                    (byte) 0
                );
            }
        }
    }


    // =====================================================
    // 8. CALCULAR CODIGO PARA PRUEBAS INTERNAS
    // =====================================================

    String codeForInterval(
            byte[] secret,
            long interval) {

        requireSecret(secret);

        if (interval < 0) {

            throw new IllegalArgumentException(
                "Intervalo incorrecto"
            );
        }

        byte[] code =
                calculateCode(
                    secret,
                    interval
                );

        try {

            return new String(
                code,
                StandardCharsets.US_ASCII
            );

        } finally {

            Arrays.fill(
                code,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 9. VALIDAR LONGITUD DEL SECRETO
    // =====================================================

    private void requireSecret(byte[] secret) {

        if (secret == null
                || secret.length != SECRET_LENGTH) {

            throw new IllegalArgumentException(
                "Secreto TOTP incorrecto"
            );
        }
    }
}
