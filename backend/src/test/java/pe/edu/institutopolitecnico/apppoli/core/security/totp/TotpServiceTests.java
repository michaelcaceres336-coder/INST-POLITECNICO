
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import java.time.Instant;

import java.util.Arrays;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.*;

class TotpServiceTests {

    private final TotpService service =
            new TotpService();

    // Secreto publico del estandar RFC 6238.
    // Exclusivamente para pruebas.

    private static final byte[] RFC_SECRET =

            "12345678901234567890"
                .getBytes(
                    StandardCharsets.US_ASCII
                );


    // =====================================================
    // 1. VECTORES OFICIALES RFC 6238
    //
    // El RFC presenta codigos de ocho digitos.
    // APP_POLI utiliza los ultimos seis.
    // =====================================================

    @Test
    void verifyOfficialRfcVectors() {

        long[] timestamps = {

            59L,

            1111111109L,

            1111111111L,

            1234567890L,

            2000000000L,

            20000000000L
        };

        String[] expectedCodes = {

            "287082",

            "081804",

            "050471",

            "005924",

            "279037",

            "353130"
        };

        for (int index = 0;
                index < timestamps.length;
                index++) {

            Instant instant =
                    Instant.ofEpochSecond(
                        timestamps[index]
                    );

            long interval =
                    service.intervalAt(instant);

            assertEquals(

                expectedCodes[index],

                service.codeForInterval(
                    RFC_SECRET,
                    interval
                )
            );

            assertEquals(

                OptionalLong.of(interval),

                service.verify(
                    RFC_SECRET,
                    expectedCodes[index],
                    instant,
                    null
                )
            );
        }
    }


    // =====================================================
    // 2. GENERACION DE SECRETOS ALEATORIOS
    // =====================================================

    @Test
    void generateIndependentSecrets() {

        byte[] first =
                service.generateSecret();

        byte[] second =
                service.generateSecret();

        try {

            assertEquals(
                20,
                first.length
            );

            assertEquals(
                20,
                second.length
            );

            assertFalse(
                Arrays.equals(first, second)
            );

            assertFalse(
                Arrays.equals(first, new byte[20])
            );

        } finally {

            Arrays.fill(first, (byte) 0);

            Arrays.fill(second, (byte) 0);
        }
    }


    // =====================================================
    // 3. CODIFICACION BASE32
    // =====================================================

    @Test
    void encodeSecretAsBase32() {

        String expected =
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

        String encoded =
                service.encodeBase32(
                    RFC_SECRET
                );

        assertEquals(
            expected,
            encoded
        );

        assertEquals(
            32,
            encoded.length()
        );

        assertTrue(
            encoded.matches("[A-Z2-7]{32}")
        );
    }


    // =====================================================
    // 4. CALCULAR INTERVALOS DE 30 SEGUNDOS
    // =====================================================

    @Test
    void calculateTimeIntervals() {

        assertEquals(
            0L,
            service.intervalAt(
                Instant.ofEpochSecond(0)
            )
        );

        assertEquals(
            0L,
            service.intervalAt(
                Instant.ofEpochSecond(29)
            )
        );

        assertEquals(
            1L,
            service.intervalAt(
                Instant.ofEpochSecond(30)
            )
        );

        assertEquals(
            1L,
            service.intervalAt(
                Instant.ofEpochSecond(59)
            )
        );

        assertEquals(
            2L,
            service.intervalAt(
                Instant.ofEpochSecond(60)
            )
        );
    }


    // =====================================================
    // 5. TOLERANCIA HORARIA
    // =====================================================

    @Test
    void acceptAdjacentTimeIntervals() {

        Instant now =
                Instant.ofEpochSecond(150);

        // Intervalo actual: 5.

        assertEquals(

            OptionalLong.of(4),

            service.verify(
                RFC_SECRET,
                "338314",
                now,
                null
            )
        );

        assertEquals(

            OptionalLong.of(5),

            service.verify(
                RFC_SECRET,
                "254676",
                now,
                null
            )
        );

        assertEquals(

            OptionalLong.of(6),

            service.verify(
                RFC_SECRET,
                "287922",
                now,
                null
            )
        );
    }


    // =====================================================
    // 6. RECHAZAR CODIGOS FUERA DE LA VENTANA
    // =====================================================

    @Test
    void rejectCodesOutsideTimeWindow() {

        Instant now =
                Instant.ofEpochSecond(150);

        // Intervalo 3: demasiado antiguo.

        assertTrue(

            service.verify(
                RFC_SECRET,
                "969429",
                now,
                null
            ).isEmpty()
        );

        // Intervalo 7: demasiado adelantado.

        assertTrue(

            service.verify(
                RFC_SECRET,
                "162583",
                now,
                null
            ).isEmpty()
        );
    }


    // =====================================================
    // 7. IMPEDIR REUTILIZACION DE CODIGOS
    // =====================================================

    @Test
    void rejectPreviouslyConsumedIntervals() {

        Instant now =
                Instant.ofEpochSecond(150);

        assertTrue(

            service.verify(
                RFC_SECRET,
                "254676",
                now,
                5L
            ).isEmpty()
        );

        assertTrue(

            service.verify(
                RFC_SECRET,
                "338314",
                now,
                5L
            ).isEmpty()
        );

        assertEquals(

            OptionalLong.of(6),

            service.verify(
                RFC_SECRET,
                "287922",
                now,
                5L
            )
        );
    }


    // =====================================================
    // 8. IMPEDIR RETROCESO DEL INTERVALO
    // =====================================================

    @Test
    void rejectIntervalsOlderThanAcceptedFutureCode() {

        Instant now =
                Instant.ofEpochSecond(150);

        // Ya se acepto el intervalo siguiente.

        long lastAccepted = 6L;

        for (String code : new String[] {

                "338314",
                "254676",
                "287922"
        }) {

            assertTrue(

                service.verify(

                    RFC_SECRET,

                    code,

                    now,

                    lastAccepted

                ).isEmpty()
            );
        }

        assertEquals(

            OptionalLong.of(7),

            service.verify(

                RFC_SECRET,

                "162583",

                Instant.ofEpochSecond(210),

                lastAccepted
            )
        );
    }


    // =====================================================
    // 9. CONSERVAR CEROS INICIALES
    // =====================================================

    @Test
    void preserveLeadingZeroes() {

        Instant now =
                Instant.ofEpochSecond(
                    1234567890L
                );

        long interval =
                service.intervalAt(now);

        assertEquals(

            "005924",

            service.codeForInterval(
                RFC_SECRET,
                interval
            )
        );

        assertTrue(

            service.verify(
                RFC_SECRET,
                "005924",
                now,
                null
            ).isPresent()
        );

        assertTrue(

            service.verify(
                RFC_SECRET,
                "5924",
                now,
                null
            ).isEmpty()
        );
    }


    // =====================================================
    // 10. RECHAZAR FORMATOS INCORRECTOS
    // =====================================================

    @Test
    void rejectMalformedCodes() {

        Instant now =
                Instant.ofEpochSecond(150);

        for (String code : new String[] {

            null,

            "",

            "12345",

            "1234567",

            "ABCDEF",

            "12 345",

            "254676 ",

            "254676\n",

            "+12345",

            "\u0661\u0662\u0663\u0664\u0665\u0666"

        }) {

            assertTrue(

                service.verify(

                    RFC_SECRET,

                    code,

                    now,

                    null

                ).isEmpty()
            );
        }

        assertTrue(

            service.verify(
                RFC_SECRET,
                "000000",
                now,
                null
            ).isEmpty()
        );
    }


    // =====================================================
    // 11. PRIMER INTERVALO UNIX
    // =====================================================

    @Test
    void acceptFirstUnixInterval() {

        assertEquals(

            OptionalLong.of(0),

            service.verify(

                RFC_SECRET,

                "755224",

                Instant.EPOCH,

                null
            )
        );

        assertTrue(

            service.verify(

                RFC_SECRET,

                "755224",

                Instant.EPOCH,

                0L

            ).isEmpty()
        );
    }


    // =====================================================
    // 12. RECHAZAR SECRETOS INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidSecrets() {

        for (byte[] secret : new byte[][] {

                null,

                new byte[0],

                new byte[19],

                new byte[21],

                new byte[32]
        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.encodeBase32(
                    secret
                )
            );

            assertThrows(

                IllegalArgumentException.class,

                () -> service.verify(

                    secret,

                    "123456",

                    Instant.EPOCH,

                    null
                )
            );
        }
    }


    // =====================================================
    // 13. RECHAZAR PARAMETROS TEMPORALES INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidTimeParameters() {

        assertThrows(

            IllegalArgumentException.class,

            () -> service.intervalAt(null)
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> service.intervalAt(
                Instant.ofEpochSecond(-1)
            )
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> service.codeForInterval(
                RFC_SECRET,
                -1L
            )
        );

        assertThrows(

            IllegalArgumentException.class,

            () -> service.verify(

                RFC_SECRET,

                "123456",

                Instant.EPOCH,

                -1L
            )
        );
    }
}
