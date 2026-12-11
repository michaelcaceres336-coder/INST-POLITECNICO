
package pe.edu.institutopolitecnico.apppoli.core.security.authorization;

import pe.edu.institutopolitecnico.apppoli.core.security.audit.SecurityAuditService;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static pe.edu.institutopolitecnico.apppoli.core.security.audit
        .SecurityAuditService.*;

public final class RoleAdministrationService {

    // =====================================================
    // 1. CONFIGURACION
    // =====================================================

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final String ADMINISTRATOR_ROLE =
            "ADMINISTRADOR_INSTITUCIONAL";

    private static final String CONTINGENCY_ROLE =
            "ACCESO_CONTINGENCIA";

    private static final String ASSIGN_PERMISSION =
            "SEGURIDAD.ROLES.ASIGNAR";

    private static final String REVOKE_PERMISSION =
            "SEGURIDAD.ROLES.REVOCAR";

    private static final String CONTINGENCY_PERMISSION =
            "SEGURIDAD.CONTINGENCIA.ACCEDER";

    private static final Pattern ROLE_CODE_PATTERN =
            Pattern.compile("[A-Z][A-Z0-9_]{0,59}");

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private final PermissionService permissionService;

    private final SecurityAuditService auditService;


    // =====================================================
    // 2. CONSTRUCTOR
    // =====================================================

    public RoleAdministrationService(
            PermissionService permissionService,
            SecurityAuditService auditService) {

        this.permissionService =
                Objects.requireNonNull(permissionService);

        this.auditService =
                Objects.requireNonNull(auditService);
    }


    // =====================================================
    // 3. ASIGNAR ROL
    //
    // El actor debe proceder de una identidad autenticada
    // y validada previamente por el backend.
    //
    // El llamador administra la transaccion y debe efectuar
    // rollback ante cualquier excepcion.
    // =====================================================

    public void assign(

            Connection connection,

            UUID installationId,

            long actorUserId,

            long targetUserId,

            String roleCode,

            UUID correlationId

    ) throws SQLException {

        validateRequest(

                connection,

                installationId,

                actorUserId,

                targetUserId,

                roleCode,

                correlationId
        );

        if (actorUserId == targetUserId) {

            throw new IllegalStateException(
                "No se permite la autoasignacion de roles"
            );
        }

        requireWriteTransaction(connection);

        lockInstallation(
                connection,
                installationId
        );

        Set<String> actorPermissions =
                authorizeActor(

                    connection,

                    actorUserId,

                    ASSIGN_PERMISSION
                );

        boolean targetEnabled =
                lockTargetUser(
                    connection,
                    targetUserId
                );

        if (!targetEnabled) {

            throw new IllegalStateException(
                "El usuario objetivo esta deshabilitado"
            );
        }

        Role role =
                lockRole(
                    connection,
                    roleCode
                );

        if (!role.enabled()) {

            throw new IllegalStateException(
                "El rol esta deshabilitado"
            );
        }

        if (CONTINGENCY_ROLE.equals(roleCode)

                || (role.system()

                    && !ADMINISTRATOR_ROLE.equals(roleCode))) {

            throw new IllegalStateException(
                "El rol requiere un procedimiento especifico"
            );
        }

        if (ADMINISTRATOR_ROLE.equals(roleCode)
                && !role.system()) {

            throw new IllegalStateException(
                "Catalogo administrativo incorrecto"
            );
        }

        Set<String> rolePermissions =
                findRolePermissions(

                    connection,

                    role.id()
                );

        if (rolePermissions.isEmpty()) {

            throw new IllegalStateException(
                "El rol no contiene permisos"
            );
        }

        if (rolePermissions.contains(
                CONTINGENCY_PERMISSION)) {

            throw new IllegalStateException(
                "El acceso de contingencia requiere autorizacion especifica"
            );
        }

        if (!actorPermissions.containsAll(
                rolePermissions)) {

            throw new IllegalStateException(
                "No se permite conceder permisos superiores a los propios"
            );
        }

        insertAssignment(

                connection,

                targetUserId,

                role.id(),

                correlationId
        );

        registerAudit(

                connection,

                installationId,

                actorUserId,

                targetUserId,

                correlationId,

                EventType.ASIGNACION_ROL
        );
    }


    // =====================================================
    // 4. REVOCAR ROL
    //
    // Permite revocar roles de usuarios deshabilitados.
    // No elimina el registro historico de asignacion.
    // =====================================================

    public void revoke(

            Connection connection,

            UUID installationId,

            long actorUserId,

            long targetUserId,

            String roleCode,

            UUID correlationId

    ) throws SQLException {

        validateRequest(

                connection,

                installationId,

                actorUserId,

                targetUserId,

                roleCode,

                correlationId
        );

        requireWriteTransaction(connection);

        lockInstallation(
                connection,
                installationId
        );

        authorizeActor(

                connection,

                actorUserId,

                REVOKE_PERMISSION
        );

        lockTargetUser(
                connection,
                targetUserId
        );

        Role role =
                lockRole(
                    connection,
                    roleCode
                );

        revokeAssignment(

                connection,

                targetUserId,

                role.id(),

                correlationId
        );

        registerAudit(

                connection,

                installationId,

                actorUserId,

                targetUserId,

                correlationId,

                EventType.REVOCACION_ROL
        );
    }


    // =====================================================
    // 5. VALIDAR SOLICITUD
    // =====================================================

    private static void validateRequest(

            Connection connection,

            UUID installationId,

            long actorUserId,

            long targetUserId,

            String roleCode,

            UUID correlationId

    ) {

        Objects.requireNonNull(connection);

        requireUuid(installationId);

        requireUuid(correlationId);

        if (actorUserId <= 0
                || targetUserId <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }

        if (roleCode == null

                || !ROLE_CODE_PATTERN
                    .matcher(roleCode)
                    .matches()) {

            throw new IllegalArgumentException(
                "Codigo de rol incorrecto"
            );
        }
    }


    // =====================================================
    // 6. TRANSACCION DE ESCRITURA
    //
    // READ COMMITTED permite consultar los permisos
    // actuales despues de adquirir el bloqueo.
    // =====================================================

    private static void requireWriteTransaction(
            Connection connection)
            throws SQLException {

        if (connection.isReadOnly()

                || connection.getAutoCommit()

                || connection.getTransactionIsolation()
                    != Connection.TRANSACTION_READ_COMMITTED) {

            throw new SQLException(
                "Se requiere transaccion de escritura READ COMMITTED"
            );
        }
    }


    // =====================================================
    // 7. BLOQUEAR INSTALACION
    //
    // Las futuras operaciones que modifiquen usuarios,
    // roles y permisos deben respetar este mismo bloqueo.
    // =====================================================

    private static void lockInstallation(

            Connection connection,

            UUID expectedInstallation

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT uuid_instalacion, estado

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
                        "Instalacion no disponible"
                    );
                }

                if (!expectedInstallation.equals(

                        result.getObject(
                            1,
                            UUID.class
                        ))) {

                    throw new IllegalStateException(
                        "Identidad de instalacion incorrecta"
                    );
                }

                if (!"OPERATIVO".equals(
                        result.getString(2))) {

                    throw new IllegalStateException(
                        "La instalacion no esta operativa"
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
    // 8. AUTORIZAR ACTOR
    // =====================================================

    private Set<String> authorizeActor(

            Connection connection,

            long actorUserId,

            String requiredPermission

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT EXISTS (

                        SELECT 1

                        FROM seguridad.tb_usuario u

                        JOIN seguridad.tb_usuario_rol ur
                            ON ur.usuario_id = u.id

                        JOIN seguridad.tb_rol r
                            ON r.id = ur.rol_id

                        WHERE u.id = ?

                          AND u.habilitado = TRUE

                          AND ur.revocado_en IS NULL

                          AND r.codigo = ?

                          AND r.es_sistema = TRUE

                          AND r.habilitado = TRUE
                    )
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(
                    1,
                    actorUserId
            );

            statement.setString(
                    2,
                    ADMINISTRATOR_ROLE
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "Identidad administrativa no verificada"
                    );
                }

                boolean administrator =
                        result.getBoolean(1);

                if (result.wasNull()
                        || result.next()) {

                    throw new SQLException(
                        "Resultado administrativo incorrecto"
                    );
                }

                if (!administrator) {

                    throw new IllegalStateException(
                        "Actor administrativo no autorizado"
                    );
                }
            }
        }

        Set<String> permissions =
                permissionService.findEffectivePermissions(

                    connection,

                    actorUserId
                );

        if (!permissions.contains(
                requiredPermission)) {

            throw new IllegalStateException(
                "Permisos administrativos insuficientes"
            );
        }

        return permissions;
    }


    // =====================================================
    // 9. BLOQUEAR USUARIO OBJETIVO
    // =====================================================

    private static boolean lockTargetUser(

            Connection connection,

            long userId

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT habilitado

                    FROM seguridad.tb_usuario

                    WHERE id = ?

                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, userId);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Usuario objetivo no disponible"
                    );
                }

                boolean enabled =
                        result.getBoolean(1);

                if (result.wasNull()
                        || result.next()) {

                    throw new SQLException(
                        "Estado del usuario incorrecto"
                    );
                }

                return enabled;
            }
        }
    }


    // =====================================================
    // 10. BLOQUEAR ROL
    // =====================================================

    private static Role lockRole(

            Connection connection,

            String roleCode

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT id, es_sistema, habilitado

                    FROM seguridad.tb_rol

                    WHERE codigo = ?

                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setString(1, roleCode);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Rol no disponible"
                    );
                }

                long roleId =
                        result.getLong(1);

                if (result.wasNull() || roleId <= 0) {

                    throw new SQLException(
                        "Identificador de rol incorrecto"
                    );
                }

                boolean system =
                        result.getBoolean(2);

                if (result.wasNull()) {

                    throw new SQLException(
                        "Tipo de rol incorrecto"
                    );
                }

                boolean enabled =
                        result.getBoolean(3);

                if (result.wasNull()
                        || result.next()) {

                    throw new SQLException(
                        "Estado de rol incorrecto"
                    );
                }

                return new Role(
                        roleId,
                        system,
                        enabled
                );
            }
        }
    }


    // =====================================================
    // 11. CONSULTAR TODOS LOS PERMISOS DEL ROL
    //
    // Incluye permisos deshabilitados para impedir que
    // puedan concederse indirectamente y activarse despues.
    // =====================================================

    private static Set<String> findRolePermissions(

            Connection connection,

            long roleId

    ) throws SQLException {

        Set<String> permissions =
                new HashSet<>();

        try (var statement =
                connection.prepareStatement("""
                    SELECT p.codigo

                    FROM seguridad.tb_rol_permiso rp

                    JOIN seguridad.tb_permiso p
                        ON p.id = rp.permiso_id

                    WHERE rp.rol_id = ?
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, roleId);

            try (var result =
                    statement.executeQuery()) {

                while (result.next()) {

                    String code =
                            result.getString(1);

                    if (code == null || code.isBlank()) {

                        throw new SQLException(
                            "Permiso de rol incorrecto"
                        );
                    }

                    permissions.add(code);
                }
            }
        }

        return permissions;
    }


    // =====================================================
    // 12. REGISTRAR ASIGNACION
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

            statement.setLong(1, userId);

            statement.setLong(2, roleId);

            statement.setObject(3, correlationId);

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "No se pudo registrar la asignacion"
                );
            }
        }
    }


    // =====================================================
    // 13. REVOCAR SIN ELIMINAR HISTORIAL
    // =====================================================

    private static void revokeAssignment(

            Connection connection,

            long userId,

            long roleId,

            UUID correlationId

    ) throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    UPDATE seguridad.tb_usuario_rol

                    SET revocado_en =
                        pg_catalog.clock_timestamp(),

                        correlacion_revocacion_id = ?

                    WHERE usuario_id = ?

                      AND rol_id = ?

                      AND revocado_en IS NULL
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setObject(1, correlationId);

            statement.setLong(2, userId);

            statement.setLong(3, roleId);

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "No existe una asignacion vigente para revocar"
                );
            }
        }
    }


    // =====================================================
    // 14. AUDITORIA TRANSACCIONAL
    // =====================================================

    private void registerAudit(

            Connection connection,

            UUID installationId,

            long actorUserId,

            long targetUserId,

            UUID correlationId,

            EventType eventType

    ) throws SQLException {

        auditService.append(

                connection,

                new Event(

                    installationId,

                    correlationId,

                    eventType,

                    Outcome.EXITO,

                    null,

                    ActorType.USUARIO_INTERNO,

                    actorUserId,

                    null,

                    null,

                    targetUserId,

                    null
                )
        );
    }


    // =====================================================
    // 15. IDENTIFICADORES Y TIPOS INTERNOS
    // =====================================================

    private static void requireUuid(UUID value) {

        if (value == null
                || ZERO_UUID.equals(value)) {

            throw new IllegalArgumentException(
                "Identificador requerido incorrecto"
            );
        }
    }

    private record Role(

            long id,

            boolean system,

            boolean enabled
    ) {
    }
}
