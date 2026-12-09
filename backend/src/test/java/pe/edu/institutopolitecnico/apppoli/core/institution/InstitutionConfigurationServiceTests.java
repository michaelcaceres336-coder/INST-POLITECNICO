
package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class InstitutionConfigurationServiceTests {

    private static final UUID INSTALLATION_ID =
            UUID.randomUUID();

    private final InstitutionConfigurationService service =
            new InstitutionConfigurationService();

    private final Connection connection =
            mock(Connection.class);

    private final PreparedStatement lockStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement insertStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement findStatement =
            mock(PreparedStatement.class);

    private final ResultSet lockResult =
            mock(ResultSet.class);

    private final ResultSet findResult =
            mock(ResultSet.class);

    @BeforeEach
    void prepare() throws Exception {

        when(connection.getAutoCommit())
                .thenReturn(false);

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.prepareStatement(
                contains("FOR UPDATE")))
                .thenReturn(lockStatement);

        when(connection.prepareStatement(
                contains(
                    "INSERT INTO core.tb_institucion"
                )))
                .thenReturn(insertStatement);

        when(connection.prepareStatement(
                contains(
                    "FROM core.tb_institucion"
                )))
                .thenReturn(findStatement);

        when(lockStatement.executeQuery())
                .thenReturn(lockResult);

        when(lockResult.next())
                .thenReturn(true);

        when(lockResult.getObject(
                1,
                UUID.class))
                .thenReturn(INSTALLATION_ID);

        when(lockResult.getString(2))
                .thenReturn(
                    "PENDIENTE_CONFIGURACION"
                );

        when(insertStatement.executeUpdate())
                .thenReturn(1);

        when(findStatement.executeQuery())
                .thenReturn(findResult);
    }

    private InstitutionData data(
            String name,
            String ruc,
            String email,
            String website,
            String country,
            String zone,
            String language,
            String currency) {

        return new InstitutionData(

                name,
                "  POLI  ",
                null,
                ruc,
                "  Direccion de prueba  ",
                email,
                null,
                website,
                country,
                zone,
                language,
                currency
        );
    }

    private InstitutionData validData() {

        return data(

                "Institucion de prueba",
                null,
                "contacto@example.test",
                "https://example.test",
                "PE",
                "America/Lima",
                "es-PE",
                "PEN"
        );
    }

    // =====================================================
    // PRUEBAS DE VALIDACION DE DATOS
    // =====================================================

    @Test
    void applyDefaultsAndNormalizeText() {

        var result = data(

                "  Institucion de prueba  ",
                null,
                "  ",
                null,
                null,
                null,
                null,
                null
        );

        assertEquals(
                "Institucion de prueba",
                result.nombreInstitucional()
        );

        assertEquals(
                "POLI",
                result.nombreCorto()
        );

        assertEquals(
                "Direccion de prueba",
                result.direccion()
        );

        assertNull(result.correoContacto());

        assertEquals("PE", result.pais());

        assertEquals(
                "America/Lima",
                result.zonaHoraria()
        );

        assertEquals("es-PE", result.idioma());

        assertEquals("PEN", result.moneda());
    }

    @Test
    void acceptRucWithValidCheckDigit() {

        var result = data(

                "Institucion de prueba",
                "20123456786",
                null,
                null,
                "pe",
                null,
                "es-pe",
                "pen"
        );

        assertEquals(
                "20123456786",
                result.ruc()
        );

        assertEquals("PE", result.pais());

        assertEquals("es-PE", result.idioma());

        assertEquals("PEN", result.moneda());
    }

    @Test
    void rejectInvalidRuc() {

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion de prueba",
                    "20123456787",
                    null, null, null,
                    null, null, null
                )
        );

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion de prueba",
                    "123456",
                    null, null, null,
                    null, null, null
                )
        );
    }

    @Test
    void rejectInvalidInstitutionName() {

        for (String name : new String[] {
                "",
                "   ",
                "A".repeat(201),
                "Institucion\nPrueba"
        }) {

            assertThrows(
                    IllegalArgumentException.class,

                    () -> data(
                        name,
                        null, null, null,
                        null, null, null, null
                    )
            );
        }
    }

    @Test
    void rejectInvalidContactData() {

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    null,
                    "correo-invalido",
                    null, null, null, null, null
                )
        );

        for (String website : new String[] {

                "javascript:alert(1)",

                "ftp://example.test",

                "https://usuario:clave@example.test",

                "https://"
        }) {

            assertThrows(
                    IllegalArgumentException.class,

                    () -> data(
                        "Institucion",
                        null,
                        null,
                        website,
                        null, null, null, null
                    )
            );
        }
    }

    @Test
    void rejectInvalidRegionalSettings() {

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    null, null, null,
                    "ZZ",
                    null, null, null
                )
        );

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    null, null, null, null,
                    "America/Inexistente",
                    null, null
                )
        );

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    null, null, null,
                    null, null,
                    "es_PE",
                    null
                )
        );

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    null, null, null,
                    null, null, null,
                    "ZZZ"
                )
        );
    }

    @Test
    void validateCountryAndRucCompatibility() {

        var result = data(

                "Institucion",
                null,
                null,
                null,
                "US",
                "America/New_York",
                "en-US",
                "USD"
        );

        assertEquals("US", result.pais());

        assertEquals("USD", result.moneda());

        assertThrows(
                IllegalArgumentException.class,

                () -> data(
                    "Institucion",
                    "20123456786",
                    null,
                    null,
                    "US",
                    "America/New_York",
                    "en-US",
                    "USD"
                )
        );
    }

    // =====================================================
    // PRUEBAS DE REGISTRO INICIAL
    // =====================================================

    @Test
    void createInstitutionSuccessfully()
            throws Exception {

        service.createInitial(
                connection,
                INSTALLATION_ID,
                validData()
        );

        verify(insertStatement).setString(
                1,
                "Institucion de prueba"
        );

        verify(insertStatement).setString(
                2,
                "POLI"
        );

        verify(insertStatement).setString(
                9,
                "PE"
        );

        verify(insertStatement).setString(
                10,
                "America/Lima"
        );

        verify(insertStatement).setString(
                11,
                "es-PE"
        );

        verify(insertStatement).setString(
                12,
                "PEN"
        );

        var order = inOrder(
                lockStatement,
                insertStatement
        );

        order.verify(lockStatement)
                .executeQuery();

        order.verify(insertStatement)
                .executeUpdate();

        verify(connection, never()).commit();

        verify(connection, never()).rollback();

        verify(connection, never()).close();
    }

    @Test
    void rejectAutoCommitConnection()
            throws Exception {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
                SQLException.class,

                () -> service.createInitial(
                    connection,
                    INSTALLATION_ID,
                    validData()
                )
        );

        verify(connection, never())
                .prepareStatement(anyString());
    }

    @Test
    void rejectReadOnlyConnection()
            throws Exception {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(
                SQLException.class,

                () -> service.createInitial(
                    connection,
                    INSTALLATION_ID,
                    validData()
                )
        );

        verify(connection, never())
                .prepareStatement(anyString());
    }

    @Test
    void rejectWrongInstallation()
            throws Exception {

        assertThrows(
                IllegalStateException.class,

                () -> service.createInitial(
                    connection,
                    UUID.randomUUID(),
                    validData()
                )
        );

        verify(insertStatement, never())
                .executeUpdate();
    }

    @Test
    void rejectOperationalInstallation()
            throws Exception {

        when(lockResult.getString(2))
                .thenReturn("OPERATIVO");

        assertThrows(
                IllegalStateException.class,

                () -> service.createInitial(
                    connection,
                    INSTALLATION_ID,
                    validData()
                )
        );

        verify(insertStatement, never())
                .executeUpdate();
    }

    @Test
    void rejectDuplicateInstitution()
            throws Exception {

        when(insertStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(
                IllegalStateException.class,

                () -> service.createInitial(
                    connection,
                    INSTALLATION_ID,
                    validData()
                )
        );

        verify(connection, never()).commit();
    }

    // =====================================================
    // PRUEBAS DE CONSULTA
    // =====================================================

    @Test
    void findEmptyInstitution()
            throws Exception {

        when(findResult.next())
                .thenReturn(false);

        assertTrue(
                service.find(connection)
                       .isEmpty()
        );

        verify(connection, never()).commit();

        verify(connection, never()).close();
    }

    @Test
    void findExistingInstitution()
            throws Exception {

        when(findResult.next())
                .thenReturn(true);

        var expected = validData();

        String[] values = {

                expected.nombreInstitucional(),
                expected.nombreCorto(),
                expected.razonSocial(),
                expected.ruc(),
                expected.direccion(),
                expected.correoContacto(),
                expected.telefono(),
                expected.sitioWeb(),
                expected.pais(),
                expected.zonaHoraria(),
                expected.idioma(),
                expected.moneda()
        };

        for (int i = 0; i < values.length; i++) {

            when(findResult.getString(i + 1))
                    .thenReturn(values[i]);
        }

        assertEquals(
                expected,
                service.find(connection)
                       .orElseThrow()
        );
    }

    @Test
    void propagateDatabaseFailure()
            throws Exception {

        when(insertStatement.executeUpdate())
                .thenThrow(
                    new SQLException(
                        "Fallo ficticio de insercion"
                    )
                );

        assertThrows(
                SQLException.class,

                () -> service.createInitial(
                    connection,
                    INSTALLATION_ID,
                    validData()
                )
        );

        verify(connection, never()).commit();

        verify(connection, never()).rollback();
    }
}
