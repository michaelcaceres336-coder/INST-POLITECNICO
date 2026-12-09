
package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;

@Component
@Profile("local-dev")
final class InstitutionSetupAuthorization {

    private static final Duration MAX_VALIDITY =
            Duration.ofMinutes(15);

    private static final Pattern TOKEN_PATTERN =
            Pattern.compile("[0-9a-f]{64}");

    private static final HexFormat HEX =
            HexFormat.of();

    private static final String PREFIX =
            "Bearer ";

    private final boolean enabled;

    private final byte[] expectedHash;

    private final Instant expiresAt;

    private final Clock clock;

    // =====================================================
    // 1. CONFIGURACION DESDE EL ENTORNO DEL SERVIDOR
    // =====================================================

    @Autowired
    InstitutionSetupAuthorization(

            @Value("${APP_POLI_INSTITUTION_SETUP_ENABLED:false}")
            boolean enabled,

            @Value("${APP_POLI_INSTITUTION_SETUP_TOKEN_SHA256:}")
            String tokenHash,

            @Value("${APP_POLI_INSTITUTION_SETUP_EXPIRES_AT:}")
            String expiration) {

        this(
            enabled,
            tokenHash,
            expiration,
            Clock.systemUTC()
        );
    }

    // =====================================================
    // 2. CONSTRUCTOR PARA VALIDACION Y PRUEBAS
    // =====================================================

    InstitutionSetupAuthorization(
            boolean enabled,
            String tokenHash,
            String expiration,
            Clock clock) {

        this.clock =
                Objects.requireNonNull(clock);

        this.enabled = enabled;

        if (!enabled) {

            this.expectedHash = null;

            this.expiresAt = null;

            return;
        }

        if (tokenHash == null

                || !TOKEN_PATTERN.matcher(
                        tokenHash
                ).matches()) {

            throw new IllegalArgumentException(
                "Hash de autorizacion institucional incorrecto"
            );
        }

        this.expectedHash =
                HEX.parseHex(tokenHash);

        if (expiration == null
                || expiration.isBlank()) {

            throw new IllegalArgumentException(
                "Expiracion de autorizacion no configurada"
            );
        }

        try {

            this.expiresAt =
                    Instant.parse(expiration);

        } catch (DateTimeParseException e) {

            throw new IllegalArgumentException(
                "Expiracion de autorizacion incorrecta"
            );
        }

        Instant maximumExpiration =
                clock.instant().plus(MAX_VALIDITY);

        if (expiresAt.isAfter(
                maximumExpiration)) {

            throw new IllegalArgumentException(
                "Vigencia de autorizacion excedida"
            );
        }
    }

    // =====================================================
    // 3. VERIFICAR DISPONIBILIDAD TEMPORAL
    // =====================================================

    boolean isAvailable() {

        return enabled

                && expiresAt != null

                && clock.instant()
                        .isBefore(expiresAt);
    }

    // =====================================================
    // 4. VALIDAR CREDENCIAL BEARER
    // =====================================================

    boolean isValidCredential(
            String authorizationHeader) {

        if (!isAvailable()) {

            return false;
        }

        if (authorizationHeader == null

                || authorizationHeader.length()
                    != PREFIX.length() + 64

                || !authorizationHeader.regionMatches(
                    true,
                    0,
                    PREFIX,
                    0,
                    PREFIX.length()
                )) {

            return false;
        }

        String token =
                authorizationHeader.substring(
                    PREFIX.length()
                );

        if (!TOKEN_PATTERN.matcher(
                token
        ).matches()) {

            return false;
        }

        byte[] rawToken =
                HEX.parseHex(token);

        byte[] calculatedHash = null;

        try {

            calculatedHash =
                    sha256(rawToken);

            return MessageDigest.isEqual(
                    calculatedHash,
                    expectedHash
                )

                && isAvailable();

        } finally {

            Arrays.fill(
                    rawToken,
                    (byte) 0
            );

            if (calculatedHash != null) {

                Arrays.fill(
                    calculatedHash,
                    (byte) 0
                );
            }
        }
    }

    // =====================================================
    // 5. CALCULAR HASH SHA-256
    // =====================================================

    private static byte[] sha256(
            byte[] value) {

        try {

            return MessageDigest

                    .getInstance("SHA-256")

                    .digest(value);

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "SHA-256 no disponible"
            );
        }
    }

    // =====================================================
    // 6. REPRESENTACION PROTEGIDA
    // =====================================================

    @Override
    public String toString() {

        return "InstitutionSetupAuthorization[PROTEGIDA]";
    }
}
