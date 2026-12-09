

package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class InstitutionSetupAuthorizationTests {

    private static final Instant NOW =
            Instant.parse(
                "2026-12-08T12:00:00Z"
            );

    private static final Clock FIXED_CLOCK =
            Clock.fixed(
                NOW,
                ZoneOffset.UTC
            );

    // Tokens ficticios exclusivos de pruebas.

    private static final String VALID_TOKEN =
            "ab".repeat(32);

    private static final String WRONG_TOKEN =
            "ac".repeat(32);

    private static final String VALID_HASH =
            hashOf(VALID_TOKEN);

    private static final String VALID_EXPIRATION =
            NOW.plusSeconds(900).toString();

    private InstitutionSetupAuthorization
            validAuthorization() {

        return new InstitutionSetupAuthorization(

                true,

                VALID_HASH,

                VALID_EXPIRATION,

                FIXED_CLOCK
        );
    }

    // =====================================================
    // 1. DESHABILITADO SIN CONFIGURACION
    // =====================================================

    @Test
    void disabledWithoutConfiguration() {

        var authorization =
                new InstitutionSetupAuthorization(

                    false,

                    "",

                    "",

                    FIXED_CLOCK
                );

        assertFalse(
                authorization.isAvailable()
        );

        assertFalse(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );
    }

    // =====================================================
    // 2. DESHABILITADO AUN CON TOKEN CORRECTO
    // =====================================================

    @Test
    void disabledWithValidConfiguration() {

        var authorization =
                new InstitutionSetupAuthorization(

                    false,

                    VALID_HASH,

                    VALID_EXPIRATION,

                    FIXED_CLOCK
                );

        assertFalse(
                authorization.isAvailable()
        );

        assertFalse(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );
    }

    // =====================================================
    // 3. ACEPTAR TOKEN CORRECTO
    // =====================================================

    @Test
    void acceptValidCredential() {

        var authorization =
                validAuthorization();

        assertTrue(
                authorization.isAvailable()
        );

        assertTrue(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );

        assertTrue(
                authorization.isValidCredential(
                    "bearer " + VALID_TOKEN
                )
        );
    }

    // =====================================================
    // 4. RECHAZAR TOKEN INCORRECTO
    // =====================================================

    @Test
    void rejectWrongCredential() {

        var authorization =
                validAuthorization();

        assertFalse(
                authorization.isValidCredential(
                    "Bearer " + WRONG_TOKEN
                )
        );
    }

    // =====================================================
    // 5. RECHAZAR FORMATOS INVALIDOS
    // =====================================================

    @Test
    void rejectMalformedCredentials() {

        var authorization =
                validAuthorization();

        String[] invalidHeaders = {

                null,

                "",

                VALID_TOKEN,

                "Basic " + VALID_TOKEN,

                "Bearer ",

                "Bearer 123456",

                "Bearer " + "z".repeat(64),

                "Bearer " + "A".repeat(64),

                "Bearer  " + VALID_TOKEN,

                "Bearer " + VALID_TOKEN + " "
        };

        for (String header : invalidHeaders) {

            assertFalse(
                authorization.isValidCredential(
                    header
                )
            );
        }
    }

    // =====================================================
    // 6. RECHAZAR TOKEN YA EXPIRADO
    // =====================================================

    @Test
    void rejectExpiredCredential() {

        for (Instant expiration : new Instant[] {

                NOW,

                NOW.minusSeconds(1)

        }) {

            var authorization =
                new InstitutionSetupAuthorization(

                    true,

                    VALID_HASH,

                    expiration.toString(),

                    FIXED_CLOCK
                );

            assertFalse(
                authorization.isAvailable()
            );

            assertFalse(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
            );
        }
    }

    // =====================================================
    // 7. EXPIRACION DURANTE LA EJECUCION
    // =====================================================

    @Test
    void expireCredentialWhileRunning() {

        Clock clock =
                mock(Clock.class);

        when(clock.instant())
                .thenReturn(NOW);

        var authorization =
                new InstitutionSetupAuthorization(

                    true,

                    VALID_HASH,

                    NOW.plusSeconds(60)
                       .toString(),

                    clock
                );

        assertTrue(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );

        when(clock.instant())
                .thenReturn(
                    NOW.plusSeconds(60)
                );

        assertFalse(
                authorization.isAvailable()
        );

        assertFalse(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );
    }

    // =====================================================
    // 8. RECHAZAR VIGENCIA SUPERIOR A 15 MINUTOS
    // =====================================================

    @Test
    void rejectExcessiveValidity() {

        assertThrows(
                IllegalArgumentException.class,

                () -> new InstitutionSetupAuthorization(

                    true,

                    VALID_HASH,

                    NOW.plusSeconds(901)
                       .toString(),

                    FIXED_CLOCK
                )
        );
    }

    // =====================================================
    // 9. RECHAZAR HASH INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidHashConfiguration() {

        for (String hash : new String[] {

                null,

                "",

                "123456",

                "z".repeat(64)

        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> new InstitutionSetupAuthorization(

                    true,

                    hash,

                    VALID_EXPIRATION,

                    FIXED_CLOCK
                )
            );
        }
    }

    // =====================================================
    // 10. RECHAZAR EXPIRACION INCORRECTA
    // =====================================================

    @Test
    void rejectInvalidExpirationConfiguration() {

        for (String expiration : new String[] {

                null,

                "",

                "fecha-incorrecta"

        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> new InstitutionSetupAuthorization(

                    true,

                    VALID_HASH,

                    expiration,

                    FIXED_CLOCK
                )
            );
        }
    }

    // =====================================================
    // 11. VALIDACIONES DURANTE LA VIGENCIA
    // =====================================================

    @Test
    void allowRepeatedValidationBeforeExpiration() {

        var authorization =
                validAuthorization();

        assertTrue(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );

        assertTrue(
                authorization.isValidCredential(
                    "Bearer " + VALID_TOKEN
                )
        );

        assertTrue(
                authorization.isAvailable()
        );

        assertEquals(
                "InstitutionSetupAuthorization[PROTEGIDA]",
                authorization.toString()
        );
    }

    // =====================================================
    // UTILIDAD PARA HASH DE PRUEBAS
    // =====================================================

    private static String hashOf(
            String token) {

        try {

            byte[] raw =
                    HexFormat.of()
                             .parseHex(token);

            byte[] hash =
                    MessageDigest

                        .getInstance("SHA-256")

                        .digest(raw);

            return HexFormat.of()
                            .formatHex(hash);

        } catch (NoSuchAlgorithmException e) {

            throw new AssertionError(e);
        }
    }
}
