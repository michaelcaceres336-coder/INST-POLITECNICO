
package pe.edu.institutopolitecnico.apppoli.core.security.audit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.mockito.ArgumentCaptor;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Types;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import static pe.edu.institutopolitecnico.apppoli.core.security.audit
        .SecurityAuditService.*;

class SecurityAuditServiceTests {

    private static final UUID INSTALLATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000001"
            );

    private static final UUID CORRELATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000002"
            );

    private static final UUID AUTHORIZATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000003"
            );

    private static final UUID AUTHENTICATOR =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000004"
            );

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private SecurityAuditService service;

    private Connection connection;

    private PreparedStatement statement;


    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() throws SQLException {

        service = new SecurityAuditService();

        connection = mock(Connection.class);

        statement = mock(PreparedStatement.class);

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.getAutoCommit())
                .thenReturn(false);

        when(connection.prepareStatement(anyString()))
                .thenReturn(statement);

        when(statement.executeUpdate())
                .thenReturn(1);
    }


    // =====================================================
    // 1. REGISTRAR EVENTO EXITOSO
    // =====================================================

    @Test
    void appendSuccessfulEvent()
            throws SQLException {

        service.append(
                connection,
                successfulEvent()
        );

        var sqlCaptor =
                ArgumentCaptor.forClass(String.class);

        verify(connection).prepareStatement(
                sqlCaptor.capture()
        );

        String sql = sqlCaptor.getValue();

        assertTrue(

                sql.contains(
                    "INSERT INTO seguridad.tb_evento_seguridad"
                )
        );

        assertFalse(
                sql.contains("fecha_evento")
        );

        assertFalse(
                sql.contains("usuario_bd")
        );

        verify(statement).setQueryTimeout(5);

        verify(statement).setObject(
                1,
                INSTALLATION
        );

        verify(statement).setObject(
                2,
                CORRELATION
        );

        verify(statement).setString(
                3,
                "FINALIZACION_INSTALACION"
        );

        verify(statement).setString(
                4,
                "EXITO"
        );

        verify(statement).setString(
                5,
                null
        );

        verify(statement).setString(
                6,
                "OPERADOR_TECNICO"
        );

        verify(statement).setNull(
                7,
                Types.BIGINT
        );

        verify(statement).setString(
                8,
                "operador-prueba"
        );

        verify(statement).setObject(
                9,
                AUTHORIZATION
        );

        verify(statement).setLong(
                10,
                42L
        );

        verify(statement).setObject(
                11,
                AUTHENTICATOR
        );

        verify(statement).executeUpdate();

        verify(statement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 2. REGISTRAR RECHAZO SIN ACTOR IDENTIFICADO
    // =====================================================

    @Test
    void appendUnidentifiedRejection()
            throws SQLException {

        Event event = new Event(

                INSTALLATION,

                CORRELATION,

                EventType.AUTORIZACION_INSTALACION,

                Outcome.RECHAZADO,

                Reason.AUTORIZACION_INVALIDA,

                ActorType.NO_IDENTIFICADO,

                null,

                null,

                null,

                null,

                null
        );

        service.append(
                connection,
                event
        );

        verify(statement).setString(
                3,
                "AUTORIZACION_INSTALACION"
        );

        verify(statement).setString(
                4,
                "RECHAZADO"
        );

        verify(statement).setString(
                5,
                "AUTORIZACION_INVALIDA"
        );

        verify(statement).setString(
                6,
                "NO_IDENTIFICADO"
        );

        verify(statement).setNull(
                7,
                Types.BIGINT
        );

        verify(statement).setString(
                8,
                null
        );

        verify(statement).setNull(
                9,
                Types.OTHER
        );

        verify(statement).setNull(
                10,
                Types.BIGINT
        );

        verify(statement).setNull(
                11,
                Types.OTHER
        );

        verify(statement).executeUpdate();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 3. ACTOR USUARIO INTERNO
    // =====================================================

    @Test
    void appendInternalActor()
            throws SQLException {

        Event event = event(

                Outcome.EXITO,

                null,

                ActorType.USUARIO_INTERNO,

                17L,

                null,

                null,

                42L,

                AUTHENTICATOR
        );

        service.append(
                connection,
                event
        );

        verify(statement).setString(
                6,
                "USUARIO_INTERNO"
        );

        verify(statement).setLong(
                7,
                17L
        );

        verify(statement).setLong(
                10,
                42L
        );
    }


    // =====================================================
    // 4. AUTORIZACION TECNICA SIN IDENTIDAD PERSONAL
    // =====================================================

    @Test
    void appendTechnicalAuthorization()
            throws SQLException {

        Event event = event(

                Outcome.EXITO,

                null,

                ActorType.AUTORIZACION_TECNICA,

                null,

                null,

                AUTHORIZATION,

                null,

                AUTHENTICATOR
        );

        service.append(
                connection,
                event
        );

        verify(statement).setString(
                6,
                "AUTORIZACION_TECNICA"
        );

        verify(statement).setObject(
                9,
                AUTHORIZATION
        );

        verify(statement).setNull(
                7,
                Types.BIGINT
        );
    }


    // =====================================================
    // 5. EVENTO GENERADO POR EL SISTEMA
    // =====================================================

    @Test
    void appendSystemEvent()
            throws SQLException {

        Event event = event(

                Outcome.ERROR,

                Reason.ERROR_INTERNO,

                ActorType.SISTEMA,

                null,

                null,

                null,

                null,

                null
        );

        service.append(
                connection,
                event
        );

        verify(statement).setString(
                4,
                "ERROR"
        );

        verify(statement).setString(
                5,
                "ERROR_INTERNO"
        );

        verify(statement).setString(
                6,
                "SISTEMA"
        );
    }


    // =====================================================
    // 6. RECHAZAR EXITO SIN ACTOR IDENTIFICADO
    // =====================================================

    @Test
    void rejectSuccessfulUnidentifiedActor() {

        assertThrows(

                IllegalArgumentException.class,

                () -> event(

                    Outcome.EXITO,

                    null,

                    ActorType.NO_IDENTIFICADO,

                    null,

                    null,

                    null,

                    null,

                    null
                )
        );

        verifyNoInteractions(
                connection,
                statement
        );
    }


    // =====================================================
    // 7. RECHAZAR COMBINACIONES DE ACTOR INVALIDAS
    // =====================================================

    @Test
    void rejectInconsistentActorFields() {

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.USUARIO_INTERNO,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.USUARIO_INTERNO,
                    17L,
                    "operador-prueba",
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.OPERADOR_TECNICO,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.AUTORIZACION_TECNICA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.SISTEMA,
                    17L,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.RECHAZADO,
                    Reason.AUTORIZACION_INVALIDA,
                    ActorType.NO_IDENTIFICADO,
                    null,
                    null,
                    AUTHORIZATION,
                    null,
                    null
                )
        );
    }


    // =====================================================
    // 8. COHERENCIA RESULTADO Y MOTIVO
    // =====================================================

    @Test
    void rejectInconsistentOutcomeAndReason() {

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    Reason.ERROR_INTERNO,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.RECHAZADO,
                    null,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.ERROR,
                    null,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );
    }


    // =====================================================
    // 9. IDENTIFICADORES DE USUARIO INVALIDOS
    // =====================================================

    @Test
    void rejectNonPositiveUserIds() {

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.USUARIO_INTERNO,
                    0L,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    -1L,
                    null
                )
        );
    }


    // =====================================================
    // 10. UUID INVALIDOS
    // =====================================================

    @Test
    void rejectZeroUuids() {

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    ZERO_UUID,
                    CORRELATION,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    INSTALLATION,
                    ZERO_UUID,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    INSTALLATION,
                    CORRELATION,
                    ZERO_UUID,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    INSTALLATION,
                    CORRELATION,
                    null,
                    ZERO_UUID
                )
        );
    }


    // =====================================================
    // 11. DATOS OBLIGATORIOS AUSENTES
    // =====================================================

    @Test
    void rejectMissingMandatoryFields() {

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    null,
                    CORRELATION,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> systemEvent(
                    INSTALLATION,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> new Event(
                    INSTALLATION,
                    CORRELATION,
                    null,
                    Outcome.EXITO,
                    null,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    null,
                    null,
                    ActorType.SISTEMA,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );

        assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null
                )
        );
    }


    // =====================================================
    // 12. REFERENCIA TECNICA INCORRECTA
    // =====================================================

    @Test
    void rejectInvalidOperatorReferences() {

        for (String invalid : new String[] {

                "",

                " ",

                "operador con espacios",

                "operador\nprueba",

                "a".repeat(81),

                "'; DROP TABLE prueba; --"

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> event(
                    Outcome.EXITO,
                    null,
                    ActorType.OPERADOR_TECNICO,
                    null,
                    invalid,
                    AUTHORIZATION,
                    null,
                    null
                )
            );
        }
    }


    // =====================================================
    // 13. CONEXION DE SOLO LECTURA
    // =====================================================

    @Test
    void rejectReadOnlyConnection()
            throws SQLException {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        verify(connection, never())
                .prepareStatement(anyString());

        verifyTransactionOwnership();
    }


    // =====================================================
    // 14. AUTOCOMMIT ACTIVADO
    // =====================================================

    @Test
    void rejectAutoCommitConnection()
            throws SQLException {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        verify(connection, never())
                .prepareStatement(anyString());

        verifyTransactionOwnership();
    }


    // =====================================================
    // 15. ARGUMENTOS AUSENTES
    // =====================================================

    @Test
    void rejectNullArguments() {

        assertThrows(

                NullPointerException.class,

                () -> service.append(
                    null,
                    successfulEvent()
                )
        );

        assertThrows(

                NullPointerException.class,

                () -> service.append(
                    connection,
                    null
                )
        );
    }


    // =====================================================
    // 16. CANTIDAD INCORRECTA DE FILAS AFECTADAS
    // =====================================================

    @Test
    void rejectUnexpectedAffectedRows()
            throws SQLException {

        when(statement.executeUpdate())
                .thenReturn(0, 2);

        assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        verify(statement, times(2)).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 17. ERROR AL PREPARAR SENTENCIA
    // =====================================================

    @Test
    void propagateStatementPreparationFailure()
            throws SQLException {

        SQLException simulated =
                new SQLException(
                    "Error JDBC ficticio",
                    "08006"
                );

        when(connection.prepareStatement(anyString()))
                .thenThrow(simulated);

        SQLException actual = assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        assertSame(
                simulated,
                actual
        );

        verifyTransactionOwnership();
    }


    // =====================================================
    // 18. ERROR AL INSERTAR AUDITORIA
    // =====================================================

    @Test
    void propagateInsertFailureWithoutRollback()
            throws SQLException {

        SQLException simulated =
                new SQLException(
                    "Error de integridad ficticio",
                    "23503"
                );

        when(statement.executeUpdate())
                .thenThrow(simulated);

        SQLException actual = assertThrows(

                SQLException.class,

                () -> service.append(
                    connection,
                    successfulEvent()
                )
        );

        assertSame(
                simulated,
                actual
        );

        verify(statement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 19. REPRESENTACION PROTEGIDA
    // =====================================================

    @Test
    void redactEventRepresentation() {

        String representation =
                successfulEvent().toString();

        assertEquals(

                "SecurityAuditEvent[PROTEGIDO]",

                representation
        );

        assertFalse(

                representation.contains(
                    "operador-prueba"
                )
        );

        assertFalse(

                representation.contains(
                    AUTHORIZATION.toString()
                )
        );
    }


    // =====================================================
    // METODOS AUXILIARES
    // =====================================================

    private static Event successfulEvent() {

        return new Event(

                INSTALLATION,

                CORRELATION,

                EventType.FINALIZACION_INSTALACION,

                Outcome.EXITO,

                null,

                ActorType.OPERADOR_TECNICO,

                null,

                "operador-prueba",

                AUTHORIZATION,

                42L,

                AUTHENTICATOR
        );
    }

    private static Event event(

            Outcome outcome,

            Reason reason,

            ActorType actorType,

            Long actorUserId,

            String actorReference,

            UUID authorizationId,

            Long targetUserId,

            UUID authenticatorId

    ) {

        return new Event(

                INSTALLATION,

                CORRELATION,

                EventType.CONFIRMACION_TOTP,

                outcome,

                reason,

                actorType,

                actorUserId,

                actorReference,

                authorizationId,

                targetUserId,

                authenticatorId
        );
    }

    private static Event systemEvent(

            UUID installationId,

            UUID correlationId,

            UUID authorizationId,

            UUID authenticatorId

    ) {

        return new Event(

                installationId,

                correlationId,

                EventType.CONFIRMACION_TOTP,

                Outcome.ERROR,

                Reason.ERROR_INTERNO,

                ActorType.SISTEMA,

                null,

                null,

                authorizationId,

                null,

                authenticatorId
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
