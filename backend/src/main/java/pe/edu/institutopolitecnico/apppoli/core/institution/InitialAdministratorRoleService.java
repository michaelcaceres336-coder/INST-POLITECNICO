
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.audit.SecurityAuditService;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Objects;
import java.util.UUID;

import static pe.edu.institutopolitecnico.apppoli.core.security.audit
        .SecurityAuditService.*;

final class InitialAdministratorRoleService {

    // =====================================================
    // 1. CONFIGURACION
    // =====================================================

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final String ADMINISTRATOR_ROLE =
            "ADMINISTRADOR_INSTITUCIONAL";

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private final SecurityAuditService auditService;


    // =====================================================
    // 2. CONSTRUCTOR
    // =====================================================

    InitialAdministratorRoleService(
            SecurityAuditService auditService) {

        this.auditService =
                Objects.requireNonNull(auditService);
    }


    // =====================================================
    // 3. ASIGNAR ROL AL ADMINISTRADOR FUNDADOR
    //
    // Uso exclusivo del coordinador de instalacion.
    //
    // La autorizacion tecnica debe haber sido validada
    // previamente por el llamador.
    //
    // No confirma ni revierte transacciones.
    // Ante cualquier error, el llamador debe hacer rollback.
    // =====================================================

    void assignInitial(

            Connection connection,

            UUID expectedInstallation,

            long userId,

            UUID authorizationId,

            UUID correlationId

    ) throws SQLException {

        Objects.requireNonNull(connection);

        requireUuid(expectedInstallation);

        requireUuid(authorizationId);

        requireUuid(correlationId);

        if (userId <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }

        requireWriteTransaction(connection);

        lockInstallation(
                connection,
                expectedInstallation
        );

        lockInitialAdministrator(
                connection,
                userId
        );

        verifyNoPreviousAssignments(
                connection
        );

        long roleId =
                lockAdministratorRole(
                    connection
                );

        insertAssignment(

                connection,

                userId,

                roleId,

                correlationId
        );

        registerAudit(

                connection,

                expectedInstallation,

                userId,

                authorizationId,

                correlationId
        );
    }


    // =====================================================
    // 4. EXIGIR TRANSACCION DE ESCRITURA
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
    // 5. BLOQUEAR Y VALIDAR INSTALACION
    // =====================================================

    private static void lockInstallation(

            Connection connection,

            UUID expectedInstallation

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT
                        uuid_instalacion,
                        estado
                    FROM core.tb_instalacion
                    WHERE id = 1
                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Instalacion no encontrada"
                    );
                }

                UUID actualInstallation =
                        result.getObject(
                            1,
                            UUID.class
                        );

                if (!expectedInstallation.equals(
                        actualInstallation)) {

                    throw new IllegalStateException(
                        "Identidad de instalacion incorrecta"
                    );
                }

                if (!"PENDIENTE_CONFIGURACION"
                        .equals(result.getString(2))) {

                    throw new IllegalStateException(
                        "La instalacion no admite asignacion inicial"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de instalacion inesperado"
                    );
                }
            }
        }
    }


    // =====================================================
    // 6. BLOQUEAR ADMINISTRADOR FUNDADOR
    //
    // El usuario debe continuar deshabilitado.
    // No se permite asignar mediante este servicio
    // a un usuario diferente del administrador inicial.
    // =====================================================

    private static void lockInitialAdministrator(

            Connection connection,

            long userId

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT u.habilitado

                    FROM core.tb_administrador_inicial ai

                    JOIN seguridad.tb_usuario u
                        ON u.id = ai.usuario_id

                    WHERE ai.id = 1
                      AND ai.usuario_id = ?

                    FOR UPDATE OF ai, u
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(
                    1,
                    userId
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "El usuario no corresponde al administrador inicial"
                    );
                }

                boolean enabled =
                        result.getBoolean(1);

                if (result.wasNull() || enabled) {

                    throw new IllegalStateException(
                        "El administrador inicial debe permanecer deshabilitado"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de administrador inesperado"
                    );
                }
            }
        }
    }


    // =====================================================
    // 7. VERIFICAR AUSENCIA DE ASIGNACIONES PREVIAS
    //
    // Aplicable solamente durante una instalacion nueva.
    // No se utiliza durante la operacion institucional.
    // =====================================================

    private static void verifyNoPreviousAssignments(
            Connection connection)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT EXISTS (

                        SELECT 1

                        FROM seguridad.tb_usuario_rol
                    )
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "No se pudo verificar el historial de roles"
                    );
                }

                boolean existing =
                        result.getBoolean(1);

                if (result.wasNull()) {

                    throw new SQLException(
                        "Resultado de asignaciones incorrecto"
                    );
                }

                if (existing) {

                    throw new IllegalStateException(
                        "Existen asignaciones de roles anteriores"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de asignaciones inesperado"
                    );
                }
            }
        }
    }


    // =====================================================
    // 8. OBTENER Y BLOQUEAR ROL ADMINISTRATIVO
    //
    // No utilizar identificadores numericos fijos.
    // El rol debe ser un rol de sistema habilitado.
    // =====================================================

    private static long lockAdministratorRole(
            Connection connection)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT id

                    FROM seguridad.tb_rol

                    WHERE codigo = ?

                      AND es_sistema = TRUE

                      AND habilitado = TRUE

                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setString(
                    1,
                    ADMINISTRATOR_ROLE
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Rol administrativo inicial no disponible"
                    );
                }

                long roleId =
                        result.getLong(1);

                if (result.wasNull() || roleId <= 0) {

                    throw new SQLException(
                        "Identificador de rol incorrecto"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de rol inesperado"
                    );
                }

                return roleId;
            }
        }
    }


    // =====================================================
    // 9. REGISTRAR ASIGNACION
    //
    // El indice parcial de V10 impide duplicados vigentes.
    // Una asignacion existente no se sobrescribe.
    // =====================================================

    private static void insertAssignment(

            Connection connection,

            long userId,

            long roleId,

            UUID correlationId

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_usuario_rol (

                        usuario_id,

                        rol_id,

                        correlacion_asignacion_id
                    )

                    VALUES (?, ?, ?)

                    ON CONFLICT (usuario_id, rol_id)

                    WHERE revocado_en IS NULL

                    DO NOTHING
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(
                    1,
                    userId
            );

            statement.setLong(
                    2,
                    roleId
            );

            statement.setObject(
                    3,
                    correlationId
            );

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "No se pudo registrar el rol inicial"
                );
            }
        }
    }


    // =====================================================
    // 10. AUDITORIA DE LA ASIGNACION
    //
    // La autorizacion tecnica no demuestra por si sola
    // la identidad personal de un operador.
    // =====================================================

    private void registerAudit(

            Connection connection,

            UUID installationId,

            long userId,

            UUID authorizationId,

            UUID correlationId

    ) throws SQLException {

        auditService.append(

                connection,

                new Event(

                    installationId,

                    correlationId,

                    EventType.ASIGNACION_ROL,

                    Outcome.EXITO,

                    null,

                    ActorType.AUTORIZACION_TECNICA,

                    null,

                    null,

                    authorizationId,

                    userId,

                    null
                )
        );
    }


    // =====================================================
    // 11. VALIDAR UUID
    // =====================================================

    private static void requireUuid(UUID value) {

        if (value == null
                || ZERO_UUID.equals(value)) {

            throw new IllegalArgumentException(
                "Identificador requerido incorrecto"
            );
        }
    }
}
