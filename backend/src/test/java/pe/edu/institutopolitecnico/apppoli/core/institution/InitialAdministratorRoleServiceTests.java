
package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import pe.edu.institutopolitecnico.apppoli.core.security.audit.SecurityAuditService;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import static pe.edu.institutopolitecnico.apppoli.core.security.audit
        .SecurityAuditService.*;

class InitialAdministratorRoleServiceTests {

    // =====================================================
    // 1. DATOS FICTICIOS
    // =====================================================

    private static final UUID INSTALLATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000001"
            );

    private static final UUID AUTHORIZATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000002"
            );

    private static final UUID CORRELATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000003"
            );

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private static final long USER_ID = 42L;

    private static final long ROLE_ID = 17L;


    private InitialAdministratorRoleService service;

    private SecurityAuditService auditService;

    private Connection connection;

    private PreparedStatement installationStatement;

    private PreparedStatement administratorStatement;

    private PreparedStatement assignmentsStatement;

    private PreparedStatement roleStatement;

    private PreparedStatement insertStatement;

    private ResultSet installationResult;

    private ResultSet administratorResult;

    private ResultSet assignmentsResult;

    private ResultSet roleResult;


    // =====================================================
    // 2. PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() throws SQLException {

        auditService =
                mock(SecurityAuditService.class);

        service =
                new InitialAdministratorRoleService(
                    auditService
                );

        connection = mock(Connection.class);

        installationStatement =
                mock(PreparedStatement.class);

        administratorStatement =
                mock(PreparedStatement.class);

        assignmentsStatement =
                mock(PreparedStatement.class);

        roleStatement =
                mock(PreparedStatement.class);

        insertStatement =
                mock(PreparedStatement.class);

        installationResult =
                mock(ResultSet.class);

        administratorResult =
                mock(ResultSet.class);

        assignmentsResult =
                mock(ResultSet.class);

        roleResult =
                mock(ResultSet.class);


        // Transaccion de escritura.

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.getAutoCommit())
                .thenReturn(false);


        // Consulta de instalacion.

        when(connection.prepareStatement(
                contains("FROM core.tb_instalacion")))

                .thenReturn(installationStatement);

        when(installationStatement.executeQuery())
                .thenReturn(installationResult);

        when(installationResult.next())
                .thenReturn(true, false);

        when(installationResult.getObject(
                1, UUID.class))

                .thenReturn(INSTALLATION);

        when(installationResult.getString(2))

                .thenReturn(
                    "PENDIENTE_CONFIGURACION"
                );


        // Administrador inicial deshabilitado.

        when(connection.prepareStatement(
                contains("FROM core.tb_administrador_inicial")))

                .thenReturn(administratorStatement);

        when(administratorStatement.executeQuery())
                .thenReturn(administratorResult);

        when(administratorResult.next())
                .thenReturn(true, false);

        when(administratorResult.getBoolean(1))
                .thenReturn(false);

        when(administratorResult.wasNull())
                .thenReturn(false);


        // No existen asignaciones previas.

        when(connection.prepareStatement(
                contains("FROM seguridad.tb_usuario_rol")))

                .thenReturn(assignmentsStatement);

        when(assignmentsStatement.executeQuery())
                .thenReturn(assignmentsResult);

        when(assignmentsResult.next())
                .thenReturn(true, false);

        when(assignmentsResult.getBoolean(1))
                .thenReturn(false);

        when(assignmentsResult.wasNull())
                .thenReturn(false);


        // Rol administrativo habilitado.

        when(connection.prepareStatement(
                contains("FROM seguridad.tb_rol")))

                .thenReturn(roleStatement);

        when(roleStatement.executeQuery())
                .thenReturn(roleResult);

        when(roleResult.next())
                .thenReturn(true, false);

        when(roleResult.getLong(1))
                .thenReturn(ROLE_ID);

        when(roleResult.wasNull())
                .thenReturn(false);


        // Insercion correcta.

        when(connection.prepareStatement(
                contains("INSERT INTO seguridad.tb_usuario_rol")))

                .thenReturn(insertStatement);

        when(insertStatement.executeUpdate())
                .thenReturn(1);
    }


    // =====================================================
    // 3. ASIGNACION Y AUDITORIA CORRECTAS
    // =====================================================

    @Test
    void assignsFounderRoleAndRegistersAudit()
            throws SQLException {

        assign();

        verify(connection).prepareStatement(
                argThat(sql ->

                    sql.contains("FROM core.tb_instalacion")

                    && sql.contains("FOR UPDATE")
                )
        );

        verify(connection).prepareStatement(
                argThat(sql ->

                    sql.contains(
                        "FROM core.tb_administrador_inicial"
                    )

                    && sql.contains("ai.usuario_id = ?")

                    && sql.contains("FOR UPDATE OF ai, u")
                )
        );

        verify(administratorStatement).setLong(
                1,
                USER_ID
        );

        verify(connection).prepareStatement(
                argThat(sql ->

                    sql.contains("FROM seguridad.tb_rol")

                    && sql.contains("es_sistema = TRUE")

                    && sql.contains("habilitado = TRUE")

                    && sql.contains("FOR UPDATE")
                )
        );

        verify(roleStatement).setString(

                1,

                "ADMINISTRADOR_INSTITUCIONAL"
        );

        verify(insertStatement).setLong(
                1,
                USER_ID
        );

        verify(insertStatement).setLong(
                2,
                ROLE_ID
        );

        verify(insertStatement).setObject(
                3,
                CORRELATION
        );

        var order = inOrder(

                installationStatement,

                administratorStatement,

                assignmentsStatement,

                roleStatement,

                insertStatement,

                auditService
        );

        order.verify(installationStatement)
                .executeQuery();

        order.verify(administratorStatement)
                .executeQuery();

        order.verify(assignmentsStatement)
                .executeQuery();

        order.verify(roleStatement)
                .executeQuery();

        order.verify(insertStatement)
                .executeUpdate();

        order.verify(auditService)
                .append(
                    connection,
                    expectedAudit()
                );

        verify(installationStatement)
                .setQueryTimeout(5);

        verify(administratorStatement)
                .setQueryTimeout(5);

        verify(assignmentsStatement)
                .setQueryTimeout(5);

        verify(roleStatement)
                .setQueryTimeout(5);

        verify(insertStatement)
                .setQueryTimeout(5);

        verify(installationStatement).close();

        verify(administratorStatement).close();

        verify(assignmentsStatement).close();

        verify(roleStatement).close();

        verify(insertStatement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 4. IDENTIFICADORES INCORRECTOS
    // =====================================================

    @Test
    void rejectsInvalidIdentifiers() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assignInitial(

                    connection,

                    ZERO_UUID,

                    USER_ID,

                    AUTHORIZATION,

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assignInitial(

                    connection,

                    INSTALLATION,

                    0L,

                    AUTHORIZATION,

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assignInitial(

                    connection,

                    INSTALLATION,

                    USER_ID,

                    null,

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assignInitial(

                    connection,

                    INSTALLATION,

                    USER_ID,

                    AUTHORIZATION,

                    ZERO_UUID
                )
        );

        verifyNoInteractions(connection);

        verifyNoInteractions(auditService);
    }


    // =====================================================
    // 5. CONEXION DE SOLO LECTURA
    // =====================================================

    @Test
    void rejectsReadOnlyConnection()
            throws SQLException {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                this::assign
        );

        verify(connection, never())
                .prepareStatement(anyString());

        verifyNoAssignment();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 6. AUTOCOMMIT ACTIVADO
    // =====================================================

    @Test
    void rejectsAutoCommit()
            throws SQLException {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                this::assign
        );

        verify(connection, never())
                .prepareStatement(anyString());

        verifyNoAssignment();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 7. INSTALACION AUSENTE
    // =====================================================

    @Test
    void rejectsMissingInstallation()
            throws SQLException {

        when(installationResult.next())
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 8. IDENTIDAD DE INSTALACION INCORRECTA
    // =====================================================

    @Test
    void rejectsWrongInstallation()
            throws SQLException {

        when(installationResult.getObject(
                1, UUID.class))

                .thenReturn(UUID.randomUUID());

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 9. INSTALACION OPERATIVA
    // =====================================================

    @Test
    void rejectsOperationalInstallation()
            throws SQLException {

        when(installationResult.getString(2))
                .thenReturn("OPERATIVO");

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 10. USUARIO NO ES EL ADMINISTRADOR FUNDADOR
    // =====================================================

    @Test
    void rejectsMissingFounder()
            throws SQLException {

        when(administratorResult.next())
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 11. USUARIO HABILITADO PREMATURAMENTE
    // =====================================================

    @Test
    void rejectsEnabledFounder()
            throws SQLException {

        when(administratorResult.getBoolean(1))
                .thenReturn(true);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 12. ESTADO DE USUARIO NULO
    // =====================================================

    @Test
    void rejectsNullFounderState()
            throws SQLException {

        when(administratorResult.wasNull())
                .thenReturn(true);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 13. ASIGNACIONES ANTERIORES
    // =====================================================

    @Test
    void rejectsPreviousAssignments()
            throws SQLException {

        when(assignmentsResult.getBoolean(1))
                .thenReturn(true);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 14. ROL ADMINISTRATIVO NO DISPONIBLE
    // =====================================================

    @Test
    void rejectsMissingAdministratorRole()
            throws SQLException {

        when(roleResult.next())
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 15. IDENTIFICADOR DE ROL INCORRECTO
    // =====================================================

    @Test
    void rejectsInvalidRoleId()
            throws SQLException {

        when(roleResult.getLong(1))
                .thenReturn(0L);

        assertThrows(

                SQLException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 16. CONFLICTO DE ASIGNACION
    // =====================================================

    @Test
    void rejectsAssignmentConflict()
            throws SQLException {

        when(insertStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verify(insertStatement).executeUpdate();

        verifyNoInteractions(auditService);

        verifyTransactionOwnership();
    }


    // =====================================================
    // 17. ERROR AL REGISTRAR AUDITORIA
    //
    // El llamador debera revertir toda la transaccion.
    // =====================================================

    @Test
    void propagatesAuditFailure()
            throws SQLException {

        SQLException simulated =
                new SQLException(
                    "Error de auditoria ficticio",
                    "08006"
                );

        doThrow(simulated)

                .when(auditService)

                .append(
                    eq(connection),
                    any(Event.class)
                );

        SQLException actual =
                assertThrows(

                    SQLException.class,

                    this::assign
                );

        assertSame(
                simulated,
                actual
        );

        verify(insertStatement).executeUpdate();

        verify(auditService).append(

                connection,

                expectedAudit()
        );

        verifyTransactionOwnership();
    }


    // =====================================================
    // 18. ERROR AL INSERTAR ASIGNACION
    // =====================================================

    @Test
    void propagatesAssignmentFailure()
            throws SQLException {

        SQLException simulated =
                new SQLException(
                    "Error de insercion ficticio",
                    "23503"
                );

        when(insertStatement.executeUpdate())
                .thenThrow(simulated);

        SQLException actual =
                assertThrows(

                    SQLException.class,

                    this::assign
                );

        assertSame(
                simulated,
                actual
        );

        verify(insertStatement).close();

        verifyNoInteractions(auditService);

        verifyTransactionOwnership();
    }


    // =====================================================
    // 19. RESULTADO DE ASIGNACIONES INVALIDO
    // =====================================================

    @Test
    void rejectsInvalidAssignmentsResult()
            throws SQLException {

        when(assignmentsResult.next())
                .thenReturn(false);

        assertThrows(

                SQLException.class,

                this::assign
        );

        verifyNoAssignment();
    }


    // =====================================================
    // 20. METODOS AUXILIARES
    // =====================================================

    private void assign() throws SQLException {

        service.assignInitial(

                connection,

                INSTALLATION,

                USER_ID,

                AUTHORIZATION,

                CORRELATION
        );
    }

    private static Event expectedAudit() {

        return new Event(

                INSTALLATION,

                CORRELATION,

                EventType.ASIGNACION_ROL,

                Outcome.EXITO,

                null,

                ActorType.AUTORIZACION_TECNICA,

                null,

                null,

                AUTHORIZATION,

                USER_ID,

                null
        );
    }

    private void verifyNoAssignment()
            throws SQLException {

        verify(insertStatement, never())
                .executeUpdate();

        verifyNoInteractions(
                auditService
        );
    }

    private void verifyTransactionOwnership()
            throws SQLException {

        verify(connection, never()).commit();

        verify(connection, never()).rollback();

        verify(connection, never()).close();

        verify(connection, never())
                .setAutoCommit(anyBoolean());

        verify(connection, never())
                .setReadOnly(anyBoolean());
    }
}
