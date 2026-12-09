
package pe.edu.institutopolitecnico.apppoli.core.security.local;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;

import java.text.Normalizer;

import java.util.Base64;
import java.util.regex.Pattern;

@Service
public final class LocalPasswordService {

    // =====================================================
    // 1. POLITICA CRIPTOGRAFICA
    // =====================================================

    private static final int SALT_LENGTH = 16;

    private static final int HASH_LENGTH = 32;

    private static final int PARALLELISM = 1;

    private static final int MEMORY_KIB = 65536;

    private static final int ITERATIONS = 3;


    // =====================================================
    // 2. POLITICA DE CONTRASENAS
    // =====================================================

    private static final int MIN_LENGTH = 15;

    private static final int MAX_LENGTH = 128;

    private static final int MAX_INPUT_UNITS = 512;


    // =====================================================
    // 3. FORMATO PHC ADMITIDO
    // =====================================================

    private static final String PHC_PREFIX =
            "$argon2id$v=19$m=65536,t=3,p=1$";

    private static final Pattern PHC_PATTERN =
            Pattern.compile(

                Pattern.quote(PHC_PREFIX)

                + "([A-Za-z0-9+/]{22})"

                + "\\$"

                + "([A-Za-z0-9+/]{43})"
            );


    // =====================================================
    // 4. MOTOR ARGON2ID
    // =====================================================

    private final Argon2PasswordEncoder encoder =
            new Argon2PasswordEncoder(

                SALT_LENGTH,

                HASH_LENGTH,

                PARALLELISM,

                MEMORY_KIB,

                ITERATIONS
            );


    // =====================================================
    // 5. GENERAR HASH
    // =====================================================

    public String hash(CharSequence password) {

        String normalized =
                normalizePassword(password);

        String encoded =
                encoder.encode(normalized);

        if (!isSupportedHash(encoded)) {

            throw new IllegalStateException(
                "Formato criptografico inesperado"
            );
        }

        return encoded;
    }


    // =====================================================
    // 6. VERIFICAR CONTRASENA
    // =====================================================

    public boolean matches(
            CharSequence password,
            String storedHash) {

        if (!isSupportedHash(storedHash)) {

            return false;
        }

        final String normalized;

        try {

            normalized =
                    normalizePassword(password);

        } catch (IllegalArgumentException exception) {

            return false;
        }

        return encoder.matches(
            normalized,
            storedHash
        );
    }


    // =====================================================
    // 7. VALIDAR FORMATO Y PARAMETROS DEL HASH
    // =====================================================

    public boolean isSupportedHash(
            String encoded) {

        if (encoded == null

                || encoded.length() !=
                    PHC_PREFIX.length() + 22 + 1 + 43) {

            return false;
        }

        var matcher =
                PHC_PATTERN.matcher(encoded);

        if (!matcher.matches()) {

            return false;
        }

        return isCanonicalBase64(
                    matcher.group(1),
                    SALT_LENGTH
                )

                && isCanonicalBase64(
                    matcher.group(2),
                    HASH_LENGTH
                );
    }


    // =====================================================
    // 8. VALIDAR BASE64 CANONICO SIN PADDING
    // =====================================================

    private boolean isCanonicalBase64(
            String value,
            int expectedLength) {

        try {

            byte[] decoded =
                    Base64.getDecoder()
                        .decode(value);

            if (decoded.length != expectedLength) {

                return false;
            }

            String canonical =
                    Base64.getEncoder()
                        .withoutPadding()
                        .encodeToString(decoded);

            return canonical.equals(value);

        } catch (IllegalArgumentException exception) {

            return false;
        }
    }


    // =====================================================
    // 9. NORMALIZACION UNICODE NFC
    // =====================================================

    private String normalizePassword(
            CharSequence password) {

        if (password == null

                || password.length() >
                    MAX_INPUT_UNITS) {

            throw invalidPassword();
        }

        String original =
                password.toString();

        if (original.length() > MAX_INPUT_UNITS) {

            throw invalidPassword();
        }

        if (original.codePoints().anyMatch(

                codePoint ->

                    Character.isISOControl(codePoint)

                    || (

                        codePoint >=
                            Character.MIN_SURROGATE

                        && codePoint <=
                            Character.MAX_SURROGATE
                    )
        )) {

            throw invalidPassword();
        }

        String normalized =
                Normalizer.normalize(

                    original,

                    Normalizer.Form.NFC
                );

        int length =
                normalized.codePointCount(

                    0,

                    normalized.length()
                );

        if (length < MIN_LENGTH

                || length > MAX_LENGTH

                || normalized.isBlank()) {

            throw invalidPassword();
        }

        // No eliminar espacios.
        // No convertir a mayusculas o minusculas.
        // No truncar la contrasena.

        return normalized;
    }


    // =====================================================
    // 10. ERROR SIN EXPONER LA CONTRASENA
    // =====================================================

    private IllegalArgumentException invalidPassword() {

        return new IllegalArgumentException(

            "La contrasena no cumple la politica de seguridad"
        );
    }
}
