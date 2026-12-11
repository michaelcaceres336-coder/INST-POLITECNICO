
package pe.edu.institutopolitecnico.apppoli.core.security.authorization;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

public final class PermissionService {

    // =====================================================
    // 1. CONFIGURACION
    // =====================================================

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final int MAX_PERMISSION_LENGTH = 100;

    private static final Pattern PERMISSION_PATTERN =
            Pattern.compile(
                "[A-Z][A-Z0-9_]*"
                + "(?:\\.[A-Z][A-Z0-9_]*){2}"
            );


    // =====================================================
    // 2. CONSULTA BASE DE PERMISOS EFECTIVOS
    //
    // Compartida por las operaciones de consulta individual
    // y listado completo de permisos.
    // =====================================================

    private static final String EFFECTIVE_PERMISSIONS_FROM = """
            FROM seguridad.tb_usuario u

            JOIN seguridad.tb_usuario_rol ur
                ON ur.usuario_id = u.id

            JOIN seguridad.tb_rol r
                ON r.id = ur.rol_id

            JOIN seguridad.tb_rol_permiso rp
                ON rp.rol_id = r.id

            JOIN seguridad.tb_permiso p
                ON p.id = rp.permiso_id

            WHERE u.id = ?

              AND u.habilitado = TRUE

              AND ur.revocado_en IS NULL

              AND r.habilitado = TRUE

              AND p.habilitado = TRUE

              AND EXISTS (

                  SELECT 1

                  FROM core.tb_instalacion i

                  WHERE i.id = 1

                    AND i.estado = 'OPERATIVO'
              )
            """;


    private static final String FIND_PERMISSIONS_SQL =

            "SELECT DISTINCT p.codigo\n"

            + EFFECTIVE_PERMISSIONS_FROM

            + "ORDER BY p.codigo";


    private static final String HAS_PERMISSION_SQL =

            "SELECT EXISTS (\n"

            + "SELECT 1\n"

            + EFFECTIVE_PERMISSIONS_FROM

            + "AND p.codigo = ?\n"

            + ")";


    // =====================================================
    // 3. CONSULTAR TODOS LOS PERMISOS EFECTIVOS
    //
    // No devuelve permisos de asignaciones revocadas,
    // usuarios, roles o permisos deshabilitados.
    //
    // La conexion pertenece al llamador.
    // =====================================================

    public Set<String> findEffectivePermissions(

            Connection connection,

            long userId

    ) throws SQLException {

        Objects.requireNonNull(connection);

        requireUserId(userId);

        Set<String> permissions =
                new LinkedHashSet<>();

        try (var statement =
                connection.prepareStatement(
                    FIND_PERMISSIONS_SQL
                )) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(
                    1,
                    userId
            );

            try (var result =
                    statement.executeQuery()) {

                while (result.next()) {

                    String permission =
                            result.getString(1);

                    if (!isValidPermissionCode(permission)) {

                        throw new SQLException(
                            "Codigo de permiso persistido incorrecto"
                        );
                    }

                    permissions.add(permission);
                }
            }
        }

        return Collections.unmodifiableSet(
                permissions
        );
    }


    // =====================================================
    // 4. COMPROBAR UN PERMISO ESPECIFICO
    //
    // No utiliza comodines, coincidencias parciales
    // ni nombres de roles como sustituto del permiso.
    // =====================================================

    public boolean hasPermission(

            Connection connection,

            long userId,

            String permissionCode

    ) throws SQLException {

        Objects.requireNonNull(connection);

        requireUserId(userId);

        requirePermissionCode(permissionCode);

        try (var statement =
                connection.prepareStatement(
                    HAS_PERMISSION_SQL
                )) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(
                    1,
                    userId
            );

            statement.setString(
                    2,
                    permissionCode
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "Resultado de autorizacion no disponible"
                    );
                }

                boolean allowed =
                        result.getBoolean(1);

                if (result.wasNull()) {

                    throw new SQLException(
                        "Resultado de autorizacion incorrecto"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de autorizacion inesperado"
                    );
                }

                return allowed;
            }
        }
    }


    // =====================================================
    // 5. VALIDACION DEL USUARIO
    // =====================================================

    private static void requireUserId(long userId) {

        if (userId <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }
    }


    // =====================================================
    // 6. VALIDACION DEL CODIGO DE PERMISO
    // =====================================================

    private static void requirePermissionCode(
            String permissionCode) {

        if (!isValidPermissionCode(permissionCode)) {

            throw new IllegalArgumentException(
                "Codigo de permiso incorrecto"
            );
        }
    }

    private static boolean isValidPermissionCode(
            String permissionCode) {

        return permissionCode != null

                && permissionCode.length()
                    <= MAX_PERMISSION_LENGTH

                && PERMISSION_PATTERN
                    .matcher(permissionCode)
                    .matches();
    }
}
