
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

class InitialAdministratorServiceTests {

    private static final UUID INSTALLATION_ID =
            UUID.randomUUID();

    private static final long PERSON_ID = 10L;

    private static final long USER_ID = 20L;

    private static final String OPERATOR =
            "OPERADOR-PRUEBA";

    private static final String EMAIL =
            "administrador@example.test";

    private final InitialAdministratorService service =
            new InitialAdministratorService();

    private final Connection connection =
            mock(Connection.class);

    private final PreparedStatement lockStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement preconditionStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement personStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement userStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement administratorStatement =
            mock(PreparedStatement.class);

    private final ResultSet lockResult =
            mock(ResultSet.class);

    private final ResultSet preconditionResult =
            mock(ResultSet.class);

    private final ResultSet personResult =
            mock(ResultSet.class);

    private final ResultSet userResult =
            mock(ResultSet.class);

    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void prepare() throws Exception {

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.getAutoCommit())
                .thenReturn(false);

        when(connection.prepareStatement(
                contains("FOR UPDATE")))
                .thenReturn(lockStatement);

        when(connection.prepareStatement(
                contains("FROM core.tb_institucion")))
                .thenReturn(preconditionStatement);

        when(connection.prepareStatement(
                contains("INSERT INTO personas.tb_persona")))
                .thenReturn(personStatement);

        when(connection.prepareStatement(
                contains("INSERT INTO seguridad.tb_usuario")))
                .thenReturn(userStatement);

        when(connection.prepareStatement(
                contains("INSERT INTO core.tb_administrador_inicial")))
                .thenReturn(administratorStatement);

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

        when(preconditionStatement.executeQuery())
                .thenReturn(preconditionResult);

        when(preconditionResult.next())
                .thenReturn(true);

        when(preconditionResult.getBoolean(1))
                .thenReturn(true);

        when(preconditionResult.getBoolean(2))
                .thenReturn(true);

        when(personStatement.executeQuery())
                .thenReturn(personResult);

        when(personResult.next())
                .thenReturn(true);

        when(personResult.getLong(1))
                .thenReturn(PERSON_ID);

        when(userStatement.executeQuery())
                .thenReturn(userResult);

        when(userResult.next())
                .thenReturn(true);

        when(userResult.getLong(1))
                .thenReturn(USER_ID);

        when(administratorStatement.executeUpdate())
                .thenReturn(1);
    }

    private InitialAdministratorData validData() {

        return new InitialAdministratorData(

            "DNI",

            "01234567",

            "PE",

            "PERSONA DE PRUEBA",

            "APELLIDO UNO",

            "APELLIDO DOS",

            EMAIL
        );
    }

    private InitialAdministratorService.CreatedAdministrator
            create() throws SQLException {

        return service.createInitial(

            connection,

            INSTALLATION_ID,

            validData(),

            OPERATOR
        );
    }

    // =====================================================
    // 1. REGISTRO CORRECTO
    // =====================================================

    @Test
    void createAdministratorSuccessfully()
            throws Exception {

        var created = create();

        assertEquals(
            PERSON_ID,
            created.personId()
        );

        assertEquals(
            USER_ID,
            created.userId()
        );

        verify(personStatement)
            .setString(1, "DNI");

        verify(personStatement)
            .setString(2, "01234567");

        verify(personStatement)
            .setString(3, "PE");

        verify(personStatement)
            .setString(4, "PERSONA DE PRUEBA");

        verify(personStatement)
            .setString(5, "APELLIDO UNO");

        verify(personStatement)
            .setString(6, "APELLIDO DOS");

        verify(userStatement)
            .setLong(1, PERSON_ID);

        verify(connection)
            .prepareStatement(
                contains("VALUES (?, FALSE)")
            );

        verify(administratorStatement)
            .setLong(1, USER_ID);

        verify(administratorStatement)
            .setString(2, EMAIL);

        verify(administratorStatement)
            .setString(3, OPERATOR);

        var order = inOrder(

            lockStatement,

            preconditionStatement,

            personStatement,

            userStatement,

            administratorStatement
        );

        order.verify(lockStatement)
                .executeQuery();

        order.verify(preconditionStatement)
                .executeQuery();

        order.verify(personStatement)
                .executeQuery();

        order.verify(userStatement)
                .executeQuery();

        order.verify(administratorStatement)
                .executeUpdate();

        verifyTransactionOwnership();
    }

    // =====================================================
    // 2. RECHAZAR CONEXION DE SOLO LECTURA
    // =====================================================

    @Test
    void rejectReadOnlyConnection()
            throws Exception {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(
            SQLException.class,
            this::create
        );

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 3. RECHAZAR AUTO-COMMIT
    // =====================================================

    @Test
    void rejectAutoCommitConnection()
            throws Exception {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
            SQLException.class,
            this::create
        );

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 4. RECHAZAR UUID INCORRECTO
    // =====================================================

    @Test
    void rejectWrongInstallation()
            throws Exception {

        when(lockResult.getObject(
                1,
                UUID.class))
                .thenReturn(UUID.randomUUID());

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();
    }

    // =====================================================
    // 5. INSTALACION NO EXISTENTE
    // =====================================================

    @Test
    void rejectMissingInstallation()
            throws Exception {

        when(lockResult.next())
                .thenReturn(false);

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();
    }

    // =====================================================
    // 6. INSTALACION YA OPERATIVA
    // =====================================================

    @Test
    void rejectOperationalInstallation()
            throws Exception {

        when(lockResult.getString(2))
                .thenReturn("OPERATIVO");

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();
    }

    // =====================================================
    // 7. INSTITUCION NO REGISTRADA
    // =====================================================

    @Test
    void rejectMissingInstitution()
            throws Exception {

        when(preconditionResult.getBoolean(1))
                .thenReturn(false);

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();

        verify(userStatement, never())
            .executeQuery();

        verify(administratorStatement, never())
            .executeUpdate();
    }

    // =====================================================
    // 8. EXISTENCIA DE REGISTROS PREVIOS
    // =====================================================

    @Test
    void rejectExistingSecurityData()
            throws Exception {

        when(preconditionResult.getBoolean(2))
                .thenReturn(false);

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();

        verify(administratorStatement, never())
            .executeUpdate();
    }

    // =====================================================
    // 9. CONDICIONES NO VERIFICADAS
    // =====================================================

    @Test
    void rejectMissingPreconditionResult()
            throws Exception {

        when(preconditionResult.next())
                .thenReturn(false);

        assertThrows(
            SQLException.class,
            this::create
        );

        verify(personStatement, never())
            .executeQuery();
    }

    // =====================================================
    // 10. OPERADOR INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidOperator()
            throws Exception {

        for (String operator : new String[] {

            null,

            "",

            " ",

            "operador con espacios",

            "A".repeat(81),

            "operador\nprueba"

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.createInitial(

                    connection,

                    INSTALLATION_ID,

                    validData(),

                    operator
                )
            );
        }

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 11. ERROR AL REGISTRAR PERSONA
    // =====================================================

    @Test
    void propagatePersonInsertFailure()
            throws Exception {

        when(personStatement.executeQuery())
                .thenThrow(

                    new SQLException(
                        "Error ficticio de persona"
                    )
                );

        assertThrows(
            SQLException.class,
            this::create
        );

        verify(userStatement, never())
            .executeQuery();

        verify(administratorStatement, never())
            .executeUpdate();

        verifyTransactionOwnership();
    }

    // =====================================================
    // 12. USUARIO SIN IDENTIFICADOR
    // =====================================================

    @Test
    void rejectMissingUserIdentifier()
            throws Exception {

        when(userResult.next())
                .thenReturn(false);

        assertThrows(
            SQLException.class,
            this::create
        );

        verify(administratorStatement, never())
            .executeUpdate();

        verifyTransactionOwnership();
    }

    // =====================================================
    // 13. DESIGNACION NO REALIZADA
    // =====================================================

    @Test
    void rejectAdministratorInsertWithoutRow()
            throws Exception {

        when(administratorStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(
            IllegalStateException.class,
            this::create
        );

        verifyTransactionOwnership();
    }

    // =====================================================
    // 14. ERROR AL DESIGNAR ADMINISTRADOR
    // =====================================================

    @Test
    void propagateAdministratorInsertFailure()
            throws Exception {

        when(administratorStatement.executeUpdate())
                .thenThrow(

                    new SQLException(
                        "Error ficticio de administrador"
                    )
                );

        assertThrows(
            SQLException.class,
            this::create
        );

        verifyTransactionOwnership();
    }

    // =====================================================
    // LA TRANSACCION PERTENECE AL COORDINADOR
    // =====================================================

    private void verifyTransactionOwnership()
            throws SQLException {

        verify(connection, never()).commit();

        verify(connection, never()).rollback();

        verify(connection, never()).close();

        verify(connection, never())
            .setAutoCommit(anyBoolean());

        verify(connection, never())
            .setTransactionIsolation(anyInt());
    }
}
