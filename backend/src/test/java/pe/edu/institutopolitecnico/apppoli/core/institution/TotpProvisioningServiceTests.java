
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;

import java.nio.charset.StandardCharsets;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class TotpProvisioningServiceTests {

    // Secreto publico de referencia para pruebas.
    // No corresponde a ninguna instalacion real.

    private static final String EXPECTED_BASE32 =
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    private TotpService totpService;

    private TotpProvisioningService service;

    private InitialAdministratorData administrator;

    private byte[] secret;


    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() {

        totpService = new TotpService();

        service =
                new TotpProvisioningService(
                    totpService
                );

        administrator =
                createAdministrator(
                    "admin@example.invalid"
                );

        secret = "12345678901234567890"
                .getBytes(StandardCharsets.US_ASCII);
    }

    @AfterEach
    void tearDown() {

        Arrays.fill(
                secret,
                (byte) 0
        );
    }


    // =====================================================
    // 1. URI COMPLETA
    // =====================================================

    @Test
    void generateExpectedProvisioningUri() {

        String expected =

                "otpauth://totp/"

                + "APP_POLI:admin%40example.invalid"

                + "?secret="

                + EXPECTED_BASE32

                + "&issuer=APP_POLI"

                + "&algorithm=SHA1"

                + "&digits=6"

                + "&period=30";

        assertEquals(

                expected,

                service.createUri(
                    administrator,
                    secret
                )
        );
    }


    // =====================================================
    // 2. ESTRUCTURA URI VALIDA
    // =====================================================

    @Test
    void generateValidUriStructure() {

        URI uri = createUri();

        assertEquals(
                "otpauth",
                uri.getScheme()
        );

        assertEquals(
                "totp",
                uri.getHost()
        );

        assertEquals(

                "/APP_POLI:admin@example.invalid",

                uri.getPath()
        );

        assertNull(uri.getFragment());

        assertNull(uri.getUserInfo());

        assertEquals(-1, uri.getPort());
    }


    // =====================================================
    // 3. NORMALIZACION DEL CORREO
    // =====================================================

    @Test
    void useNormalizedInstitutionalEmail() {

        var normalized =
                createAdministrator(
                    "Admin@EXAMPLE.INVALID"
                );

        URI uri = URI.create(

                service.createUri(
                    normalized,
                    secret
                )
        );

        assertEquals(

                "/APP_POLI:Admin@example.invalid",

                uri.getPath()
        );
    }


    // =====================================================
    // 4. CODIFICACION SEGURA DE CARACTERES
    // =====================================================

    @Test
    void encodeSpecialCharactersInAccount() {

        var special =
                createAdministrator(

                    "Ana+ops%26issuer%3Dotro"
                    + "@example.invalid"
                );

        URI uri = URI.create(

                service.createUri(
                    special,
                    secret
                )
        );

        assertEquals(

                "/APP_POLI:"
                + "Ana%2Bops%2526issuer%253Dotro"
                + "%40example.invalid",

                uri.getRawPath()
        );

        assertEquals(

                "/APP_POLI:"
                + "Ana+ops%26issuer%3Dotro"
                + "@example.invalid",

                uri.getPath()
        );

        assertEquals(

                "APP_POLI",

                parameters(uri).get("issuer")
        );

        assertEquals(
                5,
                parameters(uri).size()
        );
    }


    // =====================================================
    // 5. PARAMETROS TOTP EXACTOS
    // =====================================================

    @Test
    void includeOnlyRequiredTotpParameters() {

        Map<String, String> expected = Map.of(

                "secret", EXPECTED_BASE32,

                "issuer", "APP_POLI",

                "algorithm", "SHA1",

                "digits", "6",

                "period", "30"
        );

        assertEquals(

                expected,

                parameters(createUri())
        );
    }


    // =====================================================
    // 6. SECRETO BASE32 SIN RELLENO
    // =====================================================

    @Test
    void encodeSecretWithoutPadding() {

        String encoded =
                parameters(createUri())
                    .get("secret");

        assertEquals(
                32,
                encoded.length()
        );

        assertTrue(
                encoded.matches("[A-Z2-7]{32}")
        );

        assertEquals(
                EXPECTED_BASE32,
                encoded
        );

        assertFalse(
                encoded.contains("=")
        );
    }


    // =====================================================
    // 7. ADMINISTRADOR AUSENTE
    // =====================================================

    @Test
    void rejectMissingAdministrator() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.createUri(
                    null,
                    secret
                )
        );
    }


    // =====================================================
    // 8. SECRETO AUSENTE
    // =====================================================

    @Test
    void rejectMissingSecret() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.createUri(
                    administrator,
                    null
                )
        );
    }


    // =====================================================
    // 9. SECRETO DEMASIADO CORTO
    // =====================================================

    @Test
    void rejectShortSecret() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.createUri(

                    administrator,

                    new byte[19]
                )
        );
    }


    // =====================================================
    // 10. SECRETO DEMASIADO LARGO
    // =====================================================

    @Test
    void rejectLongSecret() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.createUri(

                    administrator,

                    new byte[21]
                )
        );
    }


    // =====================================================
    // 11. CONSERVAR EL ARREGLO ORIGINAL
    // =====================================================

    @Test
    void preserveCallerOwnedSecret() {

        byte[] original = secret.clone();

        try {

            service.createUri(
                    administrator,
                    secret
            );

            assertArrayEquals(
                    original,
                    secret
            );

        } finally {

            Arrays.fill(
                    original,
                    (byte) 0
            );
        }
    }


    // =====================================================
    // 12. SECRETOS DIFERENTES
    // =====================================================

    @Test
    void differentSecretsProduceDifferentUris() {

        byte[] anotherSecret =
                new byte[TotpService.SECRET_LENGTH];

        try {

            String first = service.createUri(

                    administrator,

                    secret
            );

            String second = service.createUri(

                    administrator,

                    anotherSecret
            );

            assertNotEquals(first, second);

        } finally {

            Arrays.fill(
                    anotherSecret,
                    (byte) 0
            );
        }
    }


    // =====================================================
    // 13. NO INCLUIR DATOS PERSONALES INNECESARIOS
    // =====================================================

    @Test
    void excludeUnnecessaryPersonalData() {

        String uri = service.createUri(

                administrator,

                secret
        );

        assertFalse(
                uri.contains("87654321")
        );

        assertFalse(
                uri.contains("PersonaFicticia")
        );

        assertFalse(
                uri.contains("ApellidoFicticio")
        );
    }


    // =====================================================
    // 14. COMPATIBILIDAD CON VINCULACION TEMPORAL
    // =====================================================

    @Test
    void integrateWithTemporaryEnrollmentSession() {

        Instant now =
                Instant.parse(
                    "2026-01-01T12:00:00Z"
                );

        Clock clock = Clock.fixed(
                now,
                ZoneOffset.UTC
        );

        var authorization =
                new InstitutionTotpEnrollmentSessionService
                    .AuthorizationContext(

                        UUID.randomUUID(),

                        UUID.randomUUID(),

                        now.plus(
                            Duration.ofMinutes(15)
                        )
                    );

        try (

            var sessions =
                new InstitutionTotpEnrollmentSessionService(
                    totpService,
                    clock
                );

            var prepared =
                sessions.prepare(
                    authorization,
                    administrator
                )

        ) {

            byte[] temporarySecret =
                    prepared.copySecret();

            try {

                URI uri = URI.create(

                        service.createUri(

                            administrator,

                            temporarySecret
                        )
                );

                String expected =
                        totpService.encodeBase32(
                            temporarySecret
                        );

                String actual =
                        parameters(uri)
                            .get("secret");

                assertTrue(

                        expected.equals(actual),

                        "El secreto de vinculacion no coincide"
                );

                assertEquals(

                        "APP_POLI",

                        parameters(uri).get("issuer")
                );

            } finally {

                Arrays.fill(
                        temporarySecret,
                        (byte) 0
                );
            }
        }
    }


    // =====================================================
    // METODOS AUXILIARES
    // =====================================================

    private URI createUri() {

        return URI.create(

                service.createUri(

                    administrator,

                    secret
                )
        );
    }

    private static InitialAdministratorData
            createAdministrator(String email) {

        return new InitialAdministratorData(

                "DNI",

                "87654321",

                "PE",

                "PersonaFicticia",

                "ApellidoFicticio",

                null,

                email
        );
    }

    private static Map<String, String> parameters(
            URI uri) {

        Map<String, String> result =
                new HashMap<>();

        for (String parameter :
                uri.getRawQuery().split("&")) {

            String[] pair =
                    parameter.split("=", 2);

            assertEquals(2, pair.length);

            String previous =
                    result.put(
                        pair[0],
                        pair[1]
                    );

            assertNull(

                    previous,

                    "Parametro TOTP duplicado"
            );
        }

        return result;
    }
}
