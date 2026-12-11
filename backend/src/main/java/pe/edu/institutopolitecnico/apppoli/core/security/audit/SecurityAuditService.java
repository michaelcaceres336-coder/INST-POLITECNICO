
package pe.edu.institutopolitecnico.apppoli.core.security.audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Types;

import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

public final class SecurityAuditService {

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private static final Pattern OPERATOR_REFERENCE =
            Pattern.compile(
                "[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}"
            );


    // =====================================================
    // 1. REGISTRAR EVENTO
    //
    // La transaccion pertenece al llamador.
    // No ejecutar commit, rollback ni cerrar la conexion.
    // =====================================================

    public void append(
            Connection connection,
            Event event)
            throws SQLException {

        Objects.requireNonNull(connection);
        Objects.requireNonNull(event);

        requireWriteTransaction(connection);

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_evento_seguridad (

                        uuid_instalacion,
                        correlacion_id,
                        tipo_evento,
                        resultado,
                        motivo,
                        actor_tipo,
                        actor_usuario_id,
                        actor_referencia,
                        autorizacion_id,
                        usuario_objetivo_id,
                        autenticador_id
                    )

                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setObject(
                    1,
                    event.installationId()
            );

            statement.setObject(
                    2,
                    event.correlationId()
            );

            statement.setString(
                    3,
                    event.type().name()
            );

            statement.setString(
                    4,
                    event.outcome().name()
            );

            statement.setString(
                    5,
                    event.reason() == null
                        ? null
                        : event.reason().name()
            );

            statement.setString(
                    6,
                    event.actorType().name()
            );

            setNullableLong(
                    statement,
                    7,
                    event.actorUserId()
            );

            statement.setString(
                    8,
                    event.actorReference()
            );

            setNullableUuid(
                    statement,
                    9,
                    event.authorizationId()
            );

            setNullableLong(
                    statement,
                    10,
                    event.targetUserId()
            );

            setNullableUuid(
                    statement,
                    11,
                    event.authenticatorId()
            );

            if (statement.executeUpdate() != 1) {

                throw new SQLException(
                    "No se pudo registrar el evento de seguridad"
                );
            }
        }
    }


    // =====================================================
    // 2. EXIGIR TRANSACCION DE ESCRITURA
    // =====================================================

    private static void requireWriteTransaction(
            Connection connection)
            throws SQLException {

        if (connection.isReadOnly()
                || connection.getAutoCommit()) {

            throw new SQLException(
                "Se requiere transaccion de escritura"
            );
        }
    }


    // =====================================================
    // 3. PARAMETROS JDBC OPCIONALES
    // =====================================================

    private static void setNullableLong(
            PreparedStatement statement,
            int position,
            Long value)
            throws SQLException {

        if (value == null) {

            statement.setNull(
                    position,
                    Types.BIGINT
            );

        } else {

            statement.setLong(
                    position,
                    value
            );
        }
    }

    private static void setNullableUuid(
            PreparedStatement statement,
            int position,
            UUID value)
            throws SQLException {

        if (value == null) {

            statement.setNull(
                    position,
                    Types.OTHER
            );

        } else {

            statement.setObject(
                    position,
                    value
            );
        }
    }


    // =====================================================
    // 4. TIPOS DE EVENTOS
    //
    // Deben coincidir con la migracion V9.
    // =====================================================

    public enum EventType {

        AUTORIZACION_INSTALACION,

        CONFIGURACION_INSTITUCIONAL,

        REGISTRO_ADMINISTRADOR_INICIAL,

        REGISTRO_CREDENCIAL_LOCAL,

        ACTIVACION_CREDENCIAL_LOCAL,

        CAMBIO_CONTRASENA_LOCAL,

        REVOCACION_CREDENCIAL_LOCAL,

        PREPARACION_TOTP,

        CANCELACION_TOTP,

        REGISTRO_TOTP,

        CONFIRMACION_TOTP,

        REVOCACION_TOTP,

        HABILITACION_USUARIO,

        DESHABILITACION_USUARIO,

        ASIGNACION_ROL,

        REVOCACION_ROL,

        VINCULACION_IDENTIDAD_M365,

        AUTENTICACION_M365,

        AUTENTICACION_LOCAL,

        ACCESO_DENEGADO,

        CIERRE_SESION,

        FINALIZACION_INSTALACION
    }


    // =====================================================
    // 5. RESULTADOS
    // =====================================================

    public enum Outcome {

        EXITO,

        RECHAZADO,

        ERROR
    }


    // =====================================================
    // 6. MOTIVOS CONTROLADOS
    //
    // Nunca almacenar excepciones o mensajes libres.
    // =====================================================

    public enum Reason {

        AUTORIZACION_INVALIDA,

        AUTORIZACION_EXPIRADA,

        INSTALACION_NO_DISPONIBLE,

        IDENTIDAD_NO_VERIFICADA,

        CREDENCIAL_INVALIDA,

        CREDENCIAL_NO_ACTIVA,

        USUARIO_DESHABILITADO,

        TOTP_INVALIDO,

        TOTP_REUTILIZADO,

        VINCULACION_EXPIRADA,

        LIMITE_INTENTOS,

        LIMITE_VINCULACIONES,

        PERMISOS_INSUFICIENTES,

        OPERACION_NO_PERMITIDA,

        ESTADO_INCOMPATIBLE,

        CONFLICTO_CONCURRENCIA,

        CLAVE_CRIPTOGRAFICA_NO_DISPONIBLE,

        ERROR_CRIPTOGRAFICO,

        ERROR_BASE_DATOS,

        ERROR_PROVEEDOR_IDENTIDAD,

        RESULTADO_TRANSACCIONAL_DESCONOCIDO,

        ERROR_INTERNO
    }


    // =====================================================
    // 7. TIPOS DE ACTORES
    // =====================================================

    public enum ActorType {

        USUARIO_INTERNO,

        OPERADOR_TECNICO,

        AUTORIZACION_TECNICA,

        SISTEMA,

        NO_IDENTIFICADO
    }


    // =====================================================
    // 8. EVENTO DE SEGURIDAD
    //
    // Debe construirse con datos confiables del backend.
    // No utilizar directamente como DTO de una solicitud HTTP.
    //
    // PostgreSQL genera la fecha, el ID y el usuario BD.
    // =====================================================

    public record Event(

            UUID installationId,

            UUID correlationId,

            EventType type,

            Outcome outcome,

            Reason reason,

            ActorType actorType,

            Long actorUserId,

            String actorReference,

            UUID authorizationId,

            Long targetUserId,

            UUID authenticatorId

    ) {

        public Event {

            requireUuid(installationId);

            requireUuid(correlationId);

            requireOptionalUuid(authorizationId);

            requireOptionalUuid(authenticatorId);

            requirePositiveId(actorUserId);

            requirePositiveId(targetUserId);

            if (type == null
                    || outcome == null
                    || actorType == null) {

                throw new IllegalArgumentException(
                    "Datos obligatorios de auditoria ausentes"
                );
            }

            validateOutcome(
                    outcome,
                    reason
            );

            validateActor(
                    actorType,
                    actorUserId,
                    actorReference,
                    authorizationId,
                    outcome
            );

            validateOperatorReference(
                    actorReference
            );
        }

        @Override
        public String toString() {

            return "SecurityAuditEvent[PROTEGIDO]";
        }
    }


    // =====================================================
    // 9. VALIDAR RESULTADO Y MOTIVO
    // =====================================================

    private static void validateOutcome(
            Outcome outcome,
            Reason reason) {

        if (outcome == Outcome.EXITO) {

            if (reason != null) {

                throw new IllegalArgumentException(
                    "Un evento exitoso no admite motivo de error"
                );
            }

        } else {

            if (reason == null) {

                throw new IllegalArgumentException(
                    "El resultado requiere un motivo"
                );
            }
        }
    }


    // =====================================================
    // 10. VALIDAR ACTOR DEL EVENTO
    // =====================================================

    private static void validateActor(
            ActorType actorType,
            Long actorUserId,
            String actorReference,
            UUID authorizationId,
            Outcome outcome) {

        boolean valid = switch (actorType) {

            case USUARIO_INTERNO ->

                actorUserId != null

                && actorReference == null;

            case OPERADOR_TECNICO ->

                actorUserId == null

                && actorReference != null;

            case AUTORIZACION_TECNICA ->

                actorUserId == null

                && actorReference == null

                && authorizationId != null;

            case SISTEMA ->

                actorUserId == null

                && actorReference == null;

            case NO_IDENTIFICADO ->

                actorUserId == null

                && actorReference == null

                && authorizationId == null

                && outcome != Outcome.EXITO;
        };

        if (!valid) {

            throw new IllegalArgumentException(
                "Identidad del actor de auditoria incorrecta"
            );
        }
    }


    // =====================================================
    // 11. VALIDAR REFERENCIA TECNICA
    // =====================================================

    private static void validateOperatorReference(
            String reference) {

        if (reference != null

                && !OPERATOR_REFERENCE
                    .matcher(reference)
                    .matches()) {

            throw new IllegalArgumentException(
                "Referencia de operador incorrecta"
            );
        }
    }


    // =====================================================
    // 12. VALIDAR IDENTIFICADORES
    // =====================================================

    private static void requireUuid(UUID value) {

        if (value == null
                || ZERO_UUID.equals(value)) {

            throw new IllegalArgumentException(
                "Identificador de auditoria incorrecto"
            );
        }
    }

    private static void requireOptionalUuid(
            UUID value) {

        if (value != null) {

            requireUuid(value);
        }
    }

    private static void requirePositiveId(Long value) {

        if (value != null && value <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }
    }
}
