
package pe.edu.institutopolitecnico.apppoli.core.security.local;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class LocalPasswordServiceTests {

    private final LocalPasswordService service =
            new LocalPasswordService();

    private static final String PASSWORD =
            "Prueba local de APP POLI 2026";

    private static final String PREFIX =
            "$argon2id$v=19$m=65536,t=3,p=1$";

    private static final String SAMPLE_FORMAT =
            PREFIX
            + "A".repeat(22)
            + "$"
            + "A".repeat(43);


    // =====================================================
    // 1. GENERAR HASH Y VERIFICAR CONTRASENA
    // =====================================================

    @Test
    void hashAndVerifyPassword() {

        String hash =
                service.hash(PASSWORD);

        assertTrue(
            hash.startsWith(PREFIX)
        );

        assertTrue(
            service.isSupportedHash(hash)
        );

        assertTrue(
            service.matches(PASSWORD, hash)
        );

        assertFalse(
            hash.contains(PASSWORD)
        );
    }


    // =====================================================
    // 2. RECHAZAR CONTRASENA INCORRECTA
    // =====================================================

    @Test
    void rejectWrongPassword() {

        String hash =
                service.hash(PASSWORD);

        assertFalse(

            service.matches(

                "Otra contrasena de prueba",

                hash
            )
        );
    }


    // =====================================================
    // 3. SALT ALEATORIO
    // =====================================================

    @Test
    void generateDifferentHashesForSamePassword() {

        String first =
                service.hash(PASSWORD);

        String second =
                service.hash(PASSWORD);

        assertNotEquals(
            first,
            second
        );

        assertTrue(
            service.matches(PASSWORD, first)
        );

        assertTrue(
            service.matches(PASSWORD, second)
        );
    }


    // =====================================================
    // 4. CONSERVAR ESPACIOS
    // =====================================================

    @Test
    void preserveLeadingAndTrailingSpaces() {

        String password =
                "  " + PASSWORD + "  ";

        String hash =
                service.hash(password);

        assertTrue(
            service.matches(password, hash)
        );

        assertFalse(
            service.matches(PASSWORD, hash)
        );
    }


    // =====================================================
    // 5. NORMALIZACION UNICODE
    // =====================================================

    @Test
    void normalizeEquivalentUnicodePasswords() {

        String composed =
                "Contrase\u00f1a institucional de prueba";

        String decomposed =
                "Contrasen\u0303a institucional de prueba";

        String hash =
                service.hash(composed);

        assertTrue(
            service.matches(decomposed, hash)
        );
    }


    // =====================================================
    // 6. LONGITUD MAXIMA UNICODE
    // =====================================================

    @Test
    void accept128UnicodeCodePoints() {

        String password =
                "\uD83D\uDD12".repeat(128);

        String hash =
                service.hash(password);

        assertTrue(
            service.matches(password, hash)
        );
    }


    // =====================================================
    // 7. RECHAZAR CONTRASENAS INVALIDAS
    // =====================================================

    @Test
    void rejectInvalidPasswords() {

        for (String password : new String[] {

            null,

            "",

            "12345678901234",

            " ".repeat(20),

            "a".repeat(129),

            "a".repeat(513),

            PASSWORD + "\n",

            PASSWORD + "\t",

            PASSWORD + "\u0000",

            PASSWORD + "\uD800"

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.hash(password)
            );
        }
    }


    // =====================================================
    // 8. VERIFICACION CON ENTRADA INVALIDA
    // =====================================================

    @Test
    void rejectInvalidPasswordDuringVerification() {

        assertFalse(
            service.matches(null, SAMPLE_FORMAT)
        );

        assertFalse(
            service.matches("", SAMPLE_FORMAT)
        );

        assertFalse(
            service.matches("1234", SAMPLE_FORMAT)
        );

        assertFalse(

            service.matches(

                "a".repeat(129),

                SAMPLE_FORMAT
            )
        );
    }


    // =====================================================
    // 9. RECHAZAR PARAMETROS CRIPTOGRAFICOS
    //    NO AUTORIZADOS
    // =====================================================

    @Test
    void rejectUnsupportedHashParameters() {

        for (String hash : new String[] {

            null,

            "",

            "texto-plano",

            SAMPLE_FORMAT.replace(
                "argon2id",
                "argon2i"
            ),

            SAMPLE_FORMAT.replace(
                "v=19",
                "v=16"
            ),

            SAMPLE_FORMAT.replace(
                "m=65536",
                "m=999999999"
            ),

            SAMPLE_FORMAT.replace(
                "t=3",
                "t=999999"
            ),

            SAMPLE_FORMAT.replace(
                "p=1",
                "p=32"
            ),

            SAMPLE_FORMAT + "$extra",

            SAMPLE_FORMAT + "\n"

        }) {

            assertFalse(
                service.isSupportedHash(hash)
            );

            assertFalse(
                service.matches(PASSWORD, hash)
            );
        }
    }


    // =====================================================
    // 10. VALIDAR LONGITUD Y BASE64 CANONICO
    // =====================================================

    @Test
    void validateCanonicalHashFormat() {

        assertTrue(
            service.isSupportedHash(SAMPLE_FORMAT)
        );

        String invalidSalt =

                PREFIX

                + "A".repeat(21)

                + "$"

                + "A".repeat(43);

        assertFalse(
            service.isSupportedHash(invalidSalt)
        );

        String invalidHash =

                PREFIX

                + "A".repeat(22)

                + "$"

                + "A".repeat(42);

        assertFalse(
            service.isSupportedHash(invalidHash)
        );

        String invalidCanonicalSalt =

                PREFIX

                + "A".repeat(21)

                + "B"

                + "$"

                + "A".repeat(43);

        assertFalse(

            service.isSupportedHash(
                invalidCanonicalSalt
            )
        );

        String invalidCanonicalHash =

                PREFIX

                + "A".repeat(22)

                + "$"

                + "A".repeat(42)

                + "B";

        assertFalse(

            service.isSupportedHash(
                invalidCanonicalHash
            )
        );
    }
}
