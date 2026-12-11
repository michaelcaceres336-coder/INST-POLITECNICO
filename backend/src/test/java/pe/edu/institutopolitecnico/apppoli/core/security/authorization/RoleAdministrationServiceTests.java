
package pe.edu.institutopolitecnico.apppoli.core.security.authorization;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import pe.edu.institutopolitecnico.apppoli.core.security.audit.SecurityAuditService;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import static pe.edu.institutopolitecnico.apppoli.core.security.audit
        .SecurityAuditService.*;

class RoleAdministrationServiceTests {

    // =====================================================
    // 1. DATOS FICTICIOS
    // =====================================================

    private static final UUID INSTALLATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000001"
            );

    private static final UUID CORRELATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000002"
            );

    private static final long ACTOR = 10L;

    private static final long TARGET = 20L;

    private static final long ROLE_ID = 30L;

    private static final String ADMIN_ROLE =
            "ADMINISTRADOR_INSTITUCIONAL";

    private static final String CONTINGENCY_ROLE =
            "ACCESO_CONTINGENCIA";

    private static final String ASSIGN =
            "SEGURIDAD.ROLES.ASIGNAR";

    private static final String REVOKE =
            "SEGURIDAD.ROLES.REVOCAR";

    private static final String CONSULT =
            "CORE.INSTITUCION.CONSULTAR";

    private static final String CONTINGENCY =
            "SEGURIDAD.CONTINGENCIA.ACCEDER";

    private RoleAdministrationService service;

    private PermissionService permissionService;

    private SecurityAuditService auditService;

    private Connection connection;

    private PreparedStatement installationStatement;

    private PreparedStatement actorStatement;

    private PreparedStatement targetStatement;

    private PreparedStatement roleStatement;

    private PreparedStatement permissionsStatement;

    private PreparedStatement insertStatement;

    private PreparedStatement revokeStatement;

    private ResultSet installationResult;

    private ResultSet actorResult;

    private ResultSet targetResult;

    private ResultSet roleResult;

    private ResultSet permissionsResult;


    // =====================================================
    // 2. PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() throws SQLException {

        permissionService =
                mock(PermissionService.class);

        auditService =
                mock(SecurityAuditService.class);

        service =
                new RoleAdministrationService(
                    permissionService,
                    auditService
                );

        connection = mock(Connection.class);

        installationStatement =
                mock(PreparedStatement.class);

        actorStatement =
                mock(PreparedStatement.class);

        targetStatement =
                mock(PreparedStatement.class);

        roleStatement =
                mock(PreparedStatement.class);

        permissionsStatement =
                mock(PreparedStatement.class);

        insertStatement =
                mock(PreparedStatement.class);

        revokeStatement =
                mock(PreparedStatement.class);

        installationResult =
                mock(ResultSet.class);

        actorResult =
                mock(ResultSet.class);

        targetResult =
                mock(ResultSet.class);

        roleResult =
                mock(ResultSet.class);

        permissionsResult =
                mock(ResultSet.class);

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.getAutoCommit())
                .thenReturn(false);

        when(connection.getTransactionIsolation())
                .thenReturn(
                    Connection.TRANSACTION_READ_COMMITTED
                );

        when(connection.prepareStatement(anyString()))
                .thenAnswer(invocation -> {

                    String sql =
                            invocation.getArgument(0);

                    if (sql.contains(
                            "FROM core.tb_instalacion")) {

                        return installationStatement;
                    }

                    if (sql.contains("SELECT EXISTS")) {

                        return actorStatement;
                    }

                    if (sql.contains(
                            "FROM seguridad.tb_usuario\n")) {

                        return targetStatement;
                    }

                    if (sql.contains(
                            "FROM seguridad.tb_rol_permiso")) {

                        return permissionsStatement;
                    }

                    if (sql.contains(
                            "FROM seguridad.tb_rol\n")) {

                        return roleStatement;
                    }

                    if (sql.contains(
                            "INSERT INTO seguridad.tb_usuario_rol")) {

                        return insertStatement;
                    }

                    if (sql.contains(
                            "UPDATE seguridad.tb_usuario_rol")) {

                        return revokeStatement;
                    }

                    throw new AssertionError(
                        "Sentencia SQL inesperada"
                    );
                });

        when(installationStatement.executeQuery())
                .thenReturn(installationResult);

        when(installationResult.next())
                .thenReturn(true, false);

        when(installationResult.getObject(
                1, UUID.class))

                .thenReturn(INSTALLATION);

        when(installationResult.getString(2))
                .thenReturn("OPERATIVO");

        when(actorStatement.executeQuery())
                .thenReturn(actorResult);

        when(actorResult.next())
                .thenReturn(true, false);

        when(actorResult.getBoolean(1))
                .thenReturn(true);

        when(permissionService.findEffectivePermissions(
                connection,
                ACTOR))

                .thenReturn(
                    Set.of(ASSIGN, REVOKE, CONSULT)
                );

        when(targetStatement.executeQuery())
                .thenReturn(targetResult);

        when(targetResult.next())
                .thenReturn(true, false);

        when(targetResult.getBoolean(1))
                .thenReturn(true);

        when(roleStatement.executeQuery())
                .thenReturn(roleResult);

        when(roleResult.next())
                .thenReturn(true, false);

        when(roleResult.getLong(1))
                .thenReturn(ROLE_ID);

        when(roleResult.getBoolean(2))
                .thenReturn(true);

        when(roleResult.getBoolean(3))
                .thenReturn(true);

        when(permissionsStatement.executeQuery())
                .thenReturn(permissionsResult);

        when(permissionsResult.next())
                .thenReturn(true, false);

        when(permissionsResult.getString(1))
                .thenReturn(CONSULT);

        when(insertStatement.executeUpdate())
                .thenReturn(1);

        when(revokeStatement.executeUpdate())
                .thenReturn(1);
    }


    // =====================================================
    // 3. ASIGNACION CORRECTA
    // =====================================================

    @Test
    void assignsRoleAndRegistersAudit()
            throws SQLException {

        assign();

        verify(actorStatement).setLong(1, ACTOR);

        verify(actorStatement).setString(
                2,
                ADMIN_ROLE
        );

        verify(targetStatement).setLong(1, TARGET);

        verify(roleStatement).setString(
                1,
                ADMIN_ROLE
        );

        verify(permissionsStatement)
                .setLong(1, ROLE_ID);

        verify(insertStatement).setLong(1, TARGET);

        verify(insertStatement).setLong(2, ROLE_ID);

        verify(insertStatement)
                .setObject(3, CORRELATION);

        var order = inOrder(

                installationStatement,

                actorStatement,

                permissionService,

                targetStatement,

                roleStatement,

                permissionsStatement,

                insertStatement,

                auditService
        );

        order.verify(installationStatement)
                .executeQuery();

        order.verify(actorStatement)
                .executeQuery();

        order.verify(permissionService)
                .findEffectivePermissions(
                    connection,
                    ACTOR
                );

        order.verify(targetStatement)
                .executeQuery();

        order.verify(roleStatement)
                .executeQuery();

        order.verify(permissionsStatement)
                .executeQuery();

        order.verify(insertStatement)
                .executeUpdate();

        order.verify(auditService)
                .append(
                    connection,
                    audit(EventType.ASIGNACION_ROL, TARGET)
                );

        verifyTransactionOwnership();
    }


    // =====================================================
    // 4. ROL PERSONALIZADO
    // =====================================================

    @Test
    void permitsCustomRoleWithinActorPermissions()
            throws SQLException {

        when(roleResult.getBoolean(2))
                .thenReturn(false);

        service.assign(

                connection,

                INSTALLATION,

                ACTOR,

                TARGET,

                "SECRETARIA_ACADEMICA",

                CORRELATION
        );

        verify(roleStatement).setString(
                1,
                "SECRETARIA_ACADEMICA"
        );

        verify(insertStatement).executeUpdate();
    }


    // =====================================================
    // 5. REVOCACION CORRECTA
    // =====================================================

    @Test
    void revokesRoleAndRegistersAudit()
            throws SQLException {

        revoke();

        verify(revokeStatement)
                .setObject(1, CORRELATION);

        verify(revokeStatement)
                .setLong(2, TARGET);

        verify(revokeStatement)
                .setLong(3, ROLE_ID);

        verify(connection).prepareStatement(

            argThat(sql ->

                sql.contains(
                    "UPDATE seguridad.tb_usuario_rol"
                )

                && sql.contains(
                    "correlacion_revocacion_id = ?"
                )

                && sql.contains(
                    "revocado_en IS NULL"
                )
            )
        );

        var order =
                inOrder(
                    revokeStatement,
                    auditService
                );

        order.verify(revokeStatement)
                .executeUpdate();

        order.verify(auditService)
                .append(
                    connection,
                    audit(EventType.REVOCACION_ROL, TARGET)
                );

        verifyNoInteractions(permissionsStatement);

        verifyTransactionOwnership();
    }


    // =====================================================
    // 6. RECHAZAR AUTOASIGNACION
    // =====================================================

    @Test
    void rejectsSelfAssignment() {

        assertThrows(

                IllegalStateException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    ACTOR,

                    ADMIN_ROLE,

                    CORRELATION
                )
        );

        verifyNoInteractions(connection);

        verifyNoWrites();
    }


    // =====================================================
    // 7. IDENTIFICADORES Y CODIGOS INVALIDOS
    // =====================================================

    @Test
    void rejectsInvalidRequest() {

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    0,

                    TARGET,

                    ADMIN_ROLE,

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.revoke(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    -1,

                    ADMIN_ROLE,

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    TARGET,

                    "ADMIN*",

                    CORRELATION
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    TARGET,

                    ADMIN_ROLE,

                    new UUID(0L, 0L)
                )
        );

        verifyNoInteractions(connection);

        verifyNoWrites();
    }


    // =====================================================
    // 8. CONEXION DE SOLO LECTURA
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

        verifyNoWrites();
    }


    // =====================================================
    // 9. AUTOCOMMIT
    // =====================================================

    @Test
    void rejectsAutoCommit()
            throws SQLException {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                this::revoke
        );

        verifyNoWrites();
    }


    // =====================================================
    // 10. AISLAMIENTO INCORRECTO
    // =====================================================

    @Test
    void rejectsUnexpectedIsolationLevel()
            throws SQLException {

        when(connection.getTransactionIsolation())
                .thenReturn(
                    Connection.TRANSACTION_REPEATABLE_READ
                );

        assertThrows(
                SQLException.class,
                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 11. INSTALACION INCORRECTA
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

        verifyNoWrites();
    }


    // =====================================================
    // 12. INSTALACION NO OPERATIVA
    // =====================================================

    @Test
    void rejectsPendingInstallation()
            throws SQLException {

        when(installationResult.getString(2))
                .thenReturn(
                    "PENDIENTE_CONFIGURACION"
                );

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoInteractions(permissionService);

        verifyNoWrites();
    }


    // =====================================================
    // 13. ACTOR SIN ROL ADMINISTRATIVO
    // =====================================================

    @Test
    void rejectsActorWithoutAdministratorRole()
            throws SQLException {

        when(actorResult.getBoolean(1))
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoInteractions(permissionService);

        verifyNoWrites();
    }


    // =====================================================
    // 14. SIN PERMISO DE ASIGNACION
    // =====================================================

    @Test
    void rejectsMissingAssignmentPermission()
            throws SQLException {

        when(permissionService.findEffectivePermissions(
                connection,
                ACTOR))

                .thenReturn(Set.of(REVOKE));

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 15. SIN PERMISO DE REVOCACION
    // =====================================================

    @Test
    void rejectsMissingRevocationPermission()
            throws SQLException {

        when(permissionService.findEffectivePermissions(
                connection,
                ACTOR))

                .thenReturn(Set.of(ASSIGN));

        assertThrows(

                IllegalStateException.class,

                this::revoke
        );

        verifyNoWrites();
    }


    // =====================================================
    // 16. USUARIO OBJETIVO DESHABILITADO
    // =====================================================

    @Test
    void rejectsAssignmentToDisabledUser()
            throws SQLException {

        when(targetResult.getBoolean(1))
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 17. ROL DESHABILITADO
    // =====================================================

    @Test
    void rejectsDisabledRole()
            throws SQLException {

        when(roleResult.getBoolean(3))
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 18. CONTINGENCIA MEDIANTE VIA ORDINARIA
    // =====================================================

    @Test
    void rejectsOrdinaryContingencyAssignment() {

        assertThrows(

                IllegalStateException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    TARGET,

                    CONTINGENCY_ROLE,

                    CORRELATION
                )
        );

        verifyNoWrites();
    }


    // =====================================================
    // 19. CONTINGENCIA MEDIANTE ROL PERSONALIZADO
    // =====================================================

    @Test
    void rejectsIndirectContingencyAssignment()
            throws SQLException {

        when(roleResult.getBoolean(2))
                .thenReturn(false);

        when(permissionsResult.getString(1))
                .thenReturn(CONTINGENCY);

        when(permissionService.findEffectivePermissions(
                connection,
                ACTOR))

                .thenReturn(

                    Set.of(
                        ASSIGN,
                        REVOKE,
                        CONTINGENCY
                    )
                );

        assertThrows(

                IllegalStateException.class,

                () -> service.assign(

                    connection,

                    INSTALLATION,

                    ACTOR,

                    TARGET,

                    "ROL_PERSONALIZADO",

                    CORRELATION
                )
        );

        verifyNoWrites();
    }


    // =====================================================
    // 20. ESCALADA DE PRIVILEGIOS
    // =====================================================

    @Test
    void rejectsGrantBeyondActorPermissions()
            throws SQLException {

        when(permissionsResult.getString(1))
                .thenReturn(
                    "FINANCIERO.PAGOS.AUTORIZAR"
                );

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 21. ROL SIN PERMISOS
    // =====================================================

    @Test
    void rejectsEmptyRole()
            throws SQLException {

        when(permissionsResult.next())
                .thenReturn(false);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoWrites();
    }


    // =====================================================
    // 22. ASIGNACION DUPLICADA
    // =====================================================

    @Test
    void rejectsDuplicateAssignment()
            throws SQLException {

        when(insertStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(

                IllegalStateException.class,

                this::assign
        );

        verifyNoInteractions(auditService);
    }


    // =====================================================
    // 23. REVOCACION DE USUARIO O ROL DESHABILITADO
    // =====================================================

    @Test
    void permitsRevocationOfDisabledUserAndRole()
            throws SQLException {

        when(targetResult.getBoolean(1))
                .thenReturn(false);

        when(roleResult.getBoolean(3))
                .thenReturn(false);

        revoke();

        verify(revokeStatement).executeUpdate();

        verify(auditService).append(

                connection,

                audit(
                    EventType.REVOCACION_ROL,
                    TARGET
                )
        );
    }


    // =====================================================
    // 24. REVOCACION DEL ACCESO DE CONTINGENCIA
    // =====================================================

    @Test
    void permitsEmergencyContingencyRevocation()
            throws SQLException {

        service.revoke(

                connection,

                INSTALLATION,

                ACTOR,

                TARGET,

                CONTINGENCY_ROLE,

                CORRELATION
        );

        verify(roleStatement).setString(

                1,

                CONTINGENCY_ROLE
        );

        verify(revokeStatement).executeUpdate();
    }


    // =====================================================
    // 25. REVOCACION SIN ASIGNACION VIGENTE
    // =====================================================

    @Test
    void rejectsMissingActiveAssignment()
            throws SQLException {

        when(revokeStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(

                IllegalStateException.class,

                this::revoke
        );

        verifyNoInteractions(auditService);
    }


    // =====================================================
    // 26. FALLO DE AUDITORIA
    // =====================================================

    @Test
    void propagatesAuditFailure()
            throws SQLException {

        SQLException simulated =
                new SQLException(
                    "Error ficticio de auditoria",
                    "08006"
                );

        doThrow(simulated)

                .when(auditService)

                .append(
                    eq(connection),
                    any(Event.class)
                );

        assertSame(

                simulated,

                assertThrows(
                    SQLException.class,
                    this::assign
                )
        );

        verify(insertStatement).executeUpdate();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 27. METODOS AUXILIARES
    // =====================================================

    private void assign() throws SQLException {

        service.assign(

                connection,

                INSTALLATION,

                ACTOR,

                TARGET,

                ADMIN_ROLE,

                CORRELATION
        );
    }

    private void revoke() throws SQLException {

        service.revoke(

                connection,

                INSTALLATION,

                ACTOR,

                TARGET,

                ADMIN_ROLE,

                CORRELATION
        );
    }

    private Event audit(

            EventType type,

            long targetUserId

    ) {

        return new Event(

                INSTALLATION,

                CORRELATION,

                type,

                Outcome.EXITO,

                null,

                ActorType.USUARIO_INTERNO,

                ACTOR,

                null,

                null,

                targetUserId,

                null
        );
    }

    private void verifyNoWrites() {

        verifyNoInteractions(
                insertStatement,
                revokeStatement,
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

        verify(connection, never())
                .setTransactionIsolation(anyInt());
    }
}
