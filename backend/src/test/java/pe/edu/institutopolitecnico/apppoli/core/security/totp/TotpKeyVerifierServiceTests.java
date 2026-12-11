
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class TotpKeyVerifierServiceTests {

    // =====================================================
    // 1. DATOS FICTICIOS
    //
    // Estos valores son publicos y se utilizan
    // exclusivamente para pruebas criptograficas.
    // =====================================================

    private static final UUID INSTALLATION =

            UUID.fromString(
                "01234567-89ab-cdef-8123-456789abcdef"
            );

    private static final UUID OTHER_INSTALLATION =

            UUID.fromString(
                "fedcba98-7654-3210-89ab-cdef01234567"
            );

    private static final int VERSION = 1;

    private static final String EXPECTED_VERIFIER =

            "3fcb50da2373d20c8552c1e9ef23b5357"

            + "94371a3ba0bb6eba0640e2c0f86f388";


    private final TotpKeyVerifierService service =
            new TotpKeyVerifierService();


    // =====================================================
    // 2. VECTOR CRIPTOGRAFICO INDEPENDIENTE
    //
    // Resultado calculado previamente mediante Python
    // utilizando HMAC-SHA256 y codificacion big-endian.
    // =====================================================

    @Test
    void matchesIndependentKnownAnswer()
            throws GeneralSecurityException {

        byte[] actual = service.createVerifier(

                INSTALLATION,

                VERSION,

                testKey()
        );

        assertEquals(

                TotpKeyVerifierService.VERIFIER_LENGTH,

                actual.length
        );

        assertEquals(

                EXPECTED_VERIFIER,

                HexFormat.of().formatHex(actual)
        );

        assertEquals(

                "HMAC_SHA256_V1",

                TotpKeyVerifierService.SCHEME
        );
    }


    // =====================================================
    // 3. SEGUNDO VECTOR: CODIFICACION BINARIA
    //
    // Verifica UUID y version de varios bytes.
    // Detecta cambios accidentales de endianness.
    // =====================================================

    @Test
    void preservesBinaryContextEncoding()
            throws GeneralSecurityException {

        byte[] actual = service.createVerifier(

                OTHER_INSTALLATION,

                0x01020304,

                testKey()
        );

        assertEquals(

                "c0c40cb2be5060df4075567ba68179134"

                + "11023705ca02574d21f3c7db3fbc061",

                HexFormat.of().formatHex(actual)
        );
    }


    // =====================================================
    // 4. RESULTADO DETERMINISTA
    // =====================================================

    @Test
    void producesDeterministicVerifier()
            throws GeneralSecurityException {

        byte[] first = service.createVerifier(

                INSTALLATION,

                VERSION,

                testKey()
        );

        byte[] second =

                new TotpKeyVerifierService()
                    .createVerifier(

                        INSTALLATION,

                        VERSION,

                        testKey()
                    );

        assertArrayEquals(
                first,
                second
        );
    }


    // =====================================================
    // 5. CLAVE DIFERENTE
    // =====================================================

    @Test
    void differentKeyProducesDifferentVerifier()
            throws GeneralSecurityException {

        byte[] key = testKey();

        byte[] original = service.createVerifier(

                INSTALLATION,

                VERSION,

                key
        );

        key[0] ^= 1;

        byte[] changed = service.createVerifier(

                INSTALLATION,

                VERSION,

                key
        );

        assertFalse(

                Arrays.equals(
                    original,
                    changed
                )
        );
    }


    // =====================================================
    // 6. INSTALACION DIFERENTE
    // =====================================================

    @Test
    void differentInstallationProducesDifferentVerifier()
            throws GeneralSecurityException {

        byte[] key = testKey();

        byte[] first = service.createVerifier(

                INSTALLATION,

                VERSION,

                key
        );

        byte[] second = service.createVerifier(

                OTHER_INSTALLATION,

                VERSION,

                key
        );

        assertFalse(

                Arrays.equals(
                    first,
                    second
                )
        );
    }


    // =====================================================
    // 7. VERSION DE CLAVE DIFERENTE
    // =====================================================

    @Test
    void differentVersionProducesDifferentVerifier()
            throws GeneralSecurityException {

        byte[] key = testKey();

        byte[] first = service.createVerifier(

                INSTALLATION,

                1,

                key
        );

        byte[] second = service.createVerifier(

                INSTALLATION,

                2,

                key
        );

        assertFalse(

                Arrays.equals(
                    first,
                    second
                )
        );
    }


    // =====================================================
    // 8. ACEPTAR IDENTIDAD CORRECTA
    // =====================================================

    @Test
    void acceptsMatchingVerifier()
            throws GeneralSecurityException {

        byte[] verifier =

                HexFormat.of()
                    .parseHex(EXPECTED_VERIFIER);

        assertTrue(

                service.matches(

                    INSTALLATION,

                    VERSION,

                    testKey(),

                    verifier
                )
        );
    }


    // =====================================================
    // 9. RECHAZAR VERIFICADOR ALTERADO
    // =====================================================

    @Test
    void rejectsModifiedVerifier()
            throws GeneralSecurityException {

        byte[] original =

                HexFormat.of()
                    .parseHex(EXPECTED_VERIFIER);

        for (int position = 0;
             position < original.length;
             position++) {

            byte[] modified = original.clone();

            modified[position] ^= 1;

            assertFalse(

                    service.matches(

                        INSTALLATION,

                        VERSION,

                        testKey(),

                        modified
                    )
            );
        }
    }


    // =====================================================
    // 10. RECHAZAR CLAVE O CONTEXTO INCORRECTOS
    // =====================================================

    @Test
    void rejectsWrongKeyOrContext()
            throws GeneralSecurityException {

        byte[] verifier =

                HexFormat.of()
                    .parseHex(EXPECTED_VERIFIER);

        byte[] wrongKey = testKey();

        wrongKey[31] ^= 1;

        assertFalse(

                service.matches(

                    INSTALLATION,

                    VERSION,

                    wrongKey,

                    verifier
                )
        );

        assertFalse(

                service.matches(

                    OTHER_INSTALLATION,

                    VERSION,

                    testKey(),

                    verifier
                )
        );

        assertFalse(

                service.matches(

                    INSTALLATION,

                    2,

                    testKey(),

                    verifier
                )
        );
    }


    // =====================================================
    // 11. UUID INVALIDOS
    // =====================================================

    @Test
    void rejectsInvalidInstallationIds() {

        for (UUID invalid : new UUID[] {

                null,

                new UUID(0L, 0L)

        }) {

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.createVerifier(

                        invalid,

                        VERSION,

                        testKey()
                    )
            );

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.matches(

                        invalid,

                        VERSION,

                        testKey(),

                        new byte[32]
                    )
            );
        }
    }


    // =====================================================
    // 12. VERSIONES INVALIDAS
    // =====================================================

    @Test
    void rejectsInvalidKeyVersions() {

        for (int invalid : new int[] {

                0,

                -1,

                Integer.MIN_VALUE

        }) {

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.createVerifier(

                        INSTALLATION,

                        invalid,

                        testKey()
                    )
            );

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.matches(

                        INSTALLATION,

                        invalid,

                        testKey(),

                        new byte[32]
                    )
            );
        }
    }


    // =====================================================
    // 13. CLAVES INVALIDAS
    // =====================================================

    @Test
    void rejectsInvalidKeyLengths() {

        for (byte[] invalid : new byte[][] {

                null,

                new byte[0],

                new byte[16],

                new byte[24],

                new byte[31],

                new byte[33],

                new byte[64]

        }) {

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.createVerifier(

                        INSTALLATION,

                        VERSION,

                        invalid
                    )
            );

            assertThrows(

                    IllegalArgumentException.class,

                    () -> service.matches(

                        INSTALLATION,

                        VERSION,

                        invalid,

                        new byte[32]
                    )
            );
        }
    }


    // =====================================================
    // 14. VERIFICADORES INVALIDOS
    // =====================================================

    @Test
    void rejectsMalformedVerifiers()
            throws GeneralSecurityException {

        for (byte[] invalid : new byte[][] {

                null,

                new byte[0],

                new byte[16],

                new byte[31],

                new byte[33],

                new byte[64]

        }) {

            assertFalse(

                    service.matches(

                        INSTALLATION,

                        VERSION,

                        testKey(),

                        invalid
                    )
            );
        }
    }


    // =====================================================
    // 15. NO MODIFICAR LOS ARREGLOS DEL LLAMADOR
    // =====================================================

    @Test
    void preservesCallerOwnedArrays()
            throws GeneralSecurityException {

        byte[] key = testKey();

        byte[] originalKey = key.clone();

        byte[] verifier =

                HexFormat.of()
                    .parseHex(EXPECTED_VERIFIER);

        byte[] originalVerifier =
                verifier.clone();

        service.createVerifier(

                INSTALLATION,

                VERSION,

                key
        );

        assertArrayEquals(
                originalKey,
                key
        );

        assertTrue(

                service.matches(

                    INSTALLATION,

                    VERSION,

                    key,

                    verifier
                )
        );

        assertArrayEquals(
                originalKey,
                key
        );

        assertArrayEquals(
                originalVerifier,
                verifier
        );
    }


    // =====================================================
    // 16. RESULTADOS INDEPENDIENTES
    // =====================================================

    @Test
    void returnsIndependentVerifierArrays()
            throws GeneralSecurityException {

        byte[] first = service.createVerifier(

                INSTALLATION,

                VERSION,

                testKey()
        );

        byte[] second = service.createVerifier(

                INSTALLATION,

                VERSION,

                testKey()
        );

        assertNotSame(
                first,
                second
        );

        assertArrayEquals(
                first,
                second
        );

        Arrays.fill(
                first,
                (byte) 0
        );

        assertEquals(

                EXPECTED_VERIFIER,

                HexFormat.of().formatHex(second)
        );

        assertEquals(

                EXPECTED_VERIFIER,

                HexFormat.of().formatHex(

                    service.createVerifier(

                        INSTALLATION,

                        VERSION,

                        testKey()
                    )
                )
        );
    }


    // =====================================================
    // 17. CLAVE FICTICIA DE PRUEBA
    //
    // Bytes desde 0x00 hasta 0x1F.
    // Nunca utilizar esta clave en un entorno real.
    // =====================================================

    private static byte[] testKey() {

        byte[] key = new byte[32];

        for (int i = 0;
             i < key.length;
             i++) {

            key[i] = (byte) i;
        }

        return key;
    }
}
