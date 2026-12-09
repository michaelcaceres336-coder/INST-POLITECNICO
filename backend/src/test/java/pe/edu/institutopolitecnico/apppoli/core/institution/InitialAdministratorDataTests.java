
package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class InitialAdministratorDataTests {

    private InitialAdministratorData data(

            String type,
            String document,
            String country,
            String names,
            String paternal,
            String maternal,
            String email) {

        return new InitialAdministratorData(

            type,
            document,
            country,
            names,
            paternal,
            maternal,
            email
        );
    }

    private InitialAdministratorData validData() {

        return data(

            "DNI",
            "01234567",
            "PE",
            "PERSONA DE PRUEBA",
            "APELLIDO UNO",
            "APELLIDO DOS",
            "administrador@example.test"
        );
    }

    // =====================================================
    // 1. NORMALIZACION GENERAL
    // =====================================================

    @Test
    void normalizeAdministratorData() {

        var result = data(

            "  dni  ",
            "  01234567  ",
            "pe",
            "  PERSONA DE PRUEBA  ",
            "  APELLIDO UNO  ",
            "  APELLIDO DOS  ",
            "  administrador@EXAMPLE.TEST  "
        );

        assertEquals(
            "DNI",
            result.tipoDocumento()
        );

        assertEquals(
            "01234567",
            result.nroDocumento()
        );

        assertEquals(
            "PE",
            result.paisEmisorDocumento()
        );

        assertEquals(
            "PERSONA DE PRUEBA",
            result.nombres()
        );

        assertEquals(
            "APELLIDO UNO",
            result.apellidoPaterno()
        );

        assertEquals(
            "APELLIDO DOS",
            result.apellidoMaterno()
        );

        assertEquals(
            "administrador@example.test",
            result.correoInstitucional()
        );
    }

    // =====================================================
    // 2. CONSERVAR NOMBRES Y CARACTERES
    // =====================================================

    @Test
    void preserveNamesAndAccents() {

        var result = data(

            "DNI",
            "01234567",
            "PE",
            "María José",
            "Peña",
            "Muñoz",
            "prueba@example.test"
        );

        assertEquals(
            "María José",
            result.nombres()
        );

        assertEquals(
            "Peña",
            result.apellidoPaterno()
        );

        assertEquals(
            "Muñoz",
            result.apellidoMaterno()
        );
    }

    // =====================================================
    // 3. APELLIDOS OPCIONALES
    // =====================================================

    @Test
    void acceptOptionalSurnames() {

        var result = data(

            "DNI",
            "01234567",
            "PE",
            "PERSONA DE PRUEBA",
            null,
            "   ",
            "prueba@example.test"
        );

        assertNull(
            result.apellidoPaterno()
        );

        assertNull(
            result.apellidoMaterno()
        );
    }

    // =====================================================
    // 4. CARNET DE EXTRANJERIA
    // =====================================================

    @Test
    void acceptForeignerDocument() {

        var result = data(

            "ce",
            "000123456",
            "PE",
            "PERSONA DE PRUEBA",
            null,
            null,
            "prueba@example.test"
        );

        assertEquals(
            "CE",
            result.tipoDocumento()
        );

        assertEquals(
            "000123456",
            result.nroDocumento()
        );
    }

    // =====================================================
    // 5. PASAPORTE
    // =====================================================

    @Test
    void acceptPassport() {

        var result = data(

            "pasaporte",
            "ab123456",
            "US",
            "PERSONA DE PRUEBA",
            null,
            null,
            "prueba@example.test"
        );

        assertEquals(
            "PASAPORTE",
            result.tipoDocumento()
        );

        assertEquals(
            "AB123456",
            result.nroDocumento()
        );
    }

    // =====================================================
    // 6. DNI INVALIDO
    // =====================================================

    @Test
    void rejectInvalidDni() {

        for (String document : new String[] {

                "1234567",
                "123456789",
                "ABCDEFGH",
                "1234ABCD"
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "DNI",
                    document,
                    "PE",
                    "PERSONA",
                    null,
                    null,
                    "prueba@example.test"
                )
            );
        }
    }

    // =====================================================
    // 7. DNI CON PAIS INCORRECTO
    // =====================================================

    @Test
    void rejectDniWithWrongCountry() {

        assertThrows(
            IllegalArgumentException.class,

            () -> data(
                "DNI",
                "01234567",
                "US",
                "PERSONA",
                null,
                null,
                "prueba@example.test"
            )
        );
    }

    // =====================================================
    // 8. TIPO DOCUMENTAL INVALIDO
    // =====================================================

    @Test
    void rejectUnsupportedDocumentType() {

        for (String type : new String[] {

                null,
                "",
                "OTRO",
                "DNI-1"
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    type,
                    "01234567",
                    "PE",
                    "PERSONA",
                    null,
                    null,
                    "prueba@example.test"
                )
            );
        }
    }

    // =====================================================
    // 9. NUMERO DOCUMENTAL INVALIDO
    // =====================================================

    @Test
    void rejectMalformedDocumentNumber() {

        for (String document : new String[] {

                null,
                "",
                "AB-123",
                "AB 123",
                "A".repeat(41)
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "PASAPORTE",
                    document,
                    "PE",
                    "PERSONA",
                    null,
                    null,
                    "prueba@example.test"
                )
            );
        }
    }

    // =====================================================
    // 10. PAIS EMISOR INVALIDO
    // =====================================================

    @Test
    void rejectInvalidCountry() {

        for (String country : new String[] {

                null,
                "",
                "ZZ",
                "PER",
                "12"
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "PASAPORTE",
                    "AB123456",
                    country,
                    "PERSONA",
                    null,
                    null,
                    "prueba@example.test"
                )
            );
        }
    }

    // =====================================================
    // 11. NOMBRES INVALIDOS
    // =====================================================

    @Test
    void rejectInvalidNames() {

        for (String names : new String[] {

                null,
                "",
                "   ",
                "A".repeat(151),
                "PERSONA\nPRUEBA"
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "DNI",
                    "01234567",
                    "PE",
                    names,
                    null,
                    null,
                    "prueba@example.test"
                )
            );
        }
    }

    // =====================================================
    // 12. APELLIDOS INVALIDOS
    // =====================================================

    @Test
    void rejectInvalidSurnames() {

        assertThrows(
            IllegalArgumentException.class,

            () -> data(
                "DNI",
                "01234567",
                "PE",
                "PERSONA",
                "A".repeat(151),
                null,
                "prueba@example.test"
            )
        );

        assertThrows(
            IllegalArgumentException.class,

            () -> data(
                "DNI",
                "01234567",
                "PE",
                "PERSONA",
                null,
                "APELLIDO\nPRUEBA",
                "prueba@example.test"
            )
        );
    }

    // =====================================================
    // 13. CORREOS INVALIDOS
    // =====================================================

    @Test
    void rejectInvalidEmails() {

        for (String email : new String[] {

                null,
                "",
                "correo-invalido",
                "usuario@",
                "@example.test",
                "usuario@@example.test",
                "usuario@example",
                "usuario@-example.test",
                "usuario@example..test",
                "usuario..prueba@example.test",
                "usuario@example.test.",
                "usuario prueba@example.test"
        }) {

            assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "DNI",
                    "01234567",
                    "PE",
                    "PERSONA",
                    null,
                    null,
                    email
                )
            );
        }
    }

    // =====================================================
    // 14. LONGITUD DEL CORREO
    // =====================================================

    @Test
    void rejectExcessiveEmailLength() {

        assertThrows(
            IllegalArgumentException.class,

            () -> data(
                "DNI",
                "01234567",
                "PE",
                "PERSONA",
                null,
                null,
                "a".repeat(65)
                    + "@example.test"
            )
        );

        assertThrows(
            IllegalArgumentException.class,

            () -> data(
                "DNI",
                "01234567",
                "PE",
                "PERSONA",
                null,
                null,
                "a".repeat(255)
                    + "@example.test"
            )
        );
    }

    // =====================================================
    // 15. NORMALIZAR DOMINIO DEL CORREO
    // =====================================================

    @Test
    void normalizeEmailDomainOnly() {

        var result = data(

            "DNI",
            "01234567",
            "PE",
            "PERSONA",
            null,
            null,
            "Administrador@EXAMPLE.TEST"
        );

        assertEquals(

            "Administrador@example.test",

            result.correoInstitucional()
        );
    }

    // =====================================================
    // 16. PROTEGER DATOS PERSONALES
    // =====================================================

    @Test
    void protectPersonalDataInToString() {

        var result = validData();

        assertEquals(

            "InitialAdministratorData[PROTEGIDO]",

            result.toString()
        );

        assertFalse(
            result.toString().contains(
                result.nroDocumento()
            )
        );

        assertFalse(
            result.toString().contains(
                result.correoInstitucional()
            )
        );

        assertFalse(
            result.toString().contains(
                result.nombres()
            )
        );
    }
}
