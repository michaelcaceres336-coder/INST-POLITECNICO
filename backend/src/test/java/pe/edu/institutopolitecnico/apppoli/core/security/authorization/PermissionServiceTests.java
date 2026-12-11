
package pe.edu.institutopolitecnico.apppoli.core.security.authorization;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.mockito.ArgumentCaptor;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PermissionServiceTests {

    private static final long USER_ID = 42L;

    private static final String CONSULT_PERMISSION =
            "CORE.INSTITUCION.CONSULTAR";

    private static final String CONFIGURE_PERMISSION =
            "CORE.INSTITUCION.CONFIGURAR";

    private static final String CONTINGENCY_PERMISSION =
            "SEGURIDAD.CONTINGENCIA.ACCEDER";

    private PermissionService service;

    private Connection connection;

    private PreparedStatement statement;

    private ResultSet result;


    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void setUp() throws SQLException {

        service = new PermissionService();

        connection = mock(Connection.class);

        statement = mock(PreparedStatement.class);

        result = mock(ResultSet.class);

        when(connection.prepareStatement(anyString()))
                .thenReturn(statement);

        when(statement.executeQuery())
                .thenReturn(result);
    }


    // =====================================================
    // 1. PERMISO CONCEDIDO
    // =====================================================

    @Test
    void grantsExistingPermission()
            throws SQLException {

        configureBooleanResult(true);

        assertTrue(

            service.hasPermission(

                connection,

                USER_ID,

                CONSULT_PERMISSION
            )
        );

        verify(statement).setLong(
                1,
                USER_ID
        );

        verify(statement).setString(
                2,
                CONSULT_PERMISSION
        );

        verify(statement).setQueryTimeout(5);

        verify(result).close();

        verify(statement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 2. PERMISO NO CONCEDIDO
    // =====================================================

    @Test
    void deniesMissingPermission()
            throws SQLException {

        configureBooleanResult(false);

        assertFalse(

            service.hasPermission(

                connection,

                USER_ID,

                CONSULT_PERMISSION
            )
        );

        verifyTransactionOwnership();
    }


    // =====================================================
    // 3. CONSULTAR MULTIPLES PERMISOS
    // =====================================================

    @Test
    void returnsEffectivePermissions()
            throws SQLException {

        when(result.next())

                .thenReturn(
                    true,
                    true,
                    false
                );

        when(result.getString(1))

                .thenReturn(

                    CONSULT_PERMISSION,

                    CONFIGURE_PERMISSION
                );

        Set<String> permissions =
                service.findEffectivePermissions(

                    connection,

                    USER_ID
                );

        assertEquals(

                Set.of(

                    CONSULT_PERMISSION,

                    CONFIGURE_PERMISSION
                ),

                permissions
        );

        verify(statement).setLong(
                1,
                USER_ID
        );

        verify(statement).setQueryTimeout(5);

        verify(result).close();

        verify(statement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 4. USUARIO SIN PERMISOS
    // =====================================================

    @Test
    void returnsEmptySetWhenNoPermissions()
            throws SQLException {

        when(result.next())
                .thenReturn(false);

        assertTrue(

            service.findEffectivePermissions(

                connection,

                USER_ID

            ).isEmpty()
        );
    }


    // =====================================================
    // 5. EVITAR PERMISOS DUPLICADOS
    // =====================================================

    @Test
    void removesDuplicatePermissions()
            throws SQLException {

        when(result.next())

                .thenReturn(

                    true,

                    true,

                    false
                );

        when(result.getString(1))

                .thenReturn(
                    CONSULT_PERMISSION
                );

        assertEquals(

                Set.of(CONSULT_PERMISSION),

                service.findEffectivePermissions(

                    connection,

                    USER_ID
                )
        );
    }


    // =====================================================
    // 6. RESULTADO INMUTABLE
    // =====================================================

    @Test
    void returnsImmutablePermissionSet()
            throws SQLException {

        when(result.next())

                .thenReturn(
                    true,
                    false
                );

        when(result.getString(1))

                .thenReturn(
                    CONSULT_PERMISSION
                );

        Set<String> permissions =
                service.findEffectivePermissions(

                    connection,

                    USER_ID
                );

        assertThrows(

                UnsupportedOperationException.class,

                () -> permissions.add(
                    CONTINGENCY_PERMISSION
                )
        );

        assertThrows(

                UnsupportedOperationException.class,

                () -> permissions.remove(
                    CONSULT_PERMISSION
                )
        );
    }


    // =====================================================
    // 7. IDENTIFICADORES INVALIDOS
    // =====================================================

    @Test
    void rejectsInvalidUserIds() {

        for (long invalidId : new long[] {

                0L,

                -1L,

                Long.MIN_VALUE

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.hasPermission(

                    connection,

                    invalidId,

                    CONSULT_PERMISSION
                )
            );

            assertThrows(

                IllegalArgumentException.class,

                () -> service.findEffectivePermissions(

                    connection,

                    invalidId
                )
            );
        }

        verifyNoInteractions(connection);
    }


    // =====================================================
    // 8. CODIGOS DE PERMISO INVALIDOS
    // =====================================================

    @Test
    void rejectsInvalidPermissionCodes() {

        for (String invalidCode : new String[] {

                null,

                "",

                " ",

                "*",

                "CORE.*",

                "CORE.INSTITUCION.*",

                "CORE.INSTITUCION",

                "core.institucion.consultar",

                " CORE.INSTITUCION.CONSULTAR",

                "CORE.INSTITUCION.CONSULTAR ",

                "CORE.INSTITUCION.CONSULTAR.EXTRA",

                "CORE.INSTITUCION.CONSULTAR\n",

                "CORE.INSTITUCION.' OR 1=1 --",

                "CORE.INSTITUCION." + "A".repeat(100)

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.hasPermission(

                    connection,

                    USER_ID,

                    invalidCode
                )
            );
        }

        verifyNoInteractions(connection);
    }


    // =====================================================
    // 9. CONEXION AUSENTE
    // =====================================================

    @Test
    void rejectsMissingConnection() {

        assertThrows(

                NullPointerException.class,

                () -> service.hasPermission(

                    null,

                    USER_ID,

                    CONSULT_PERMISSION
                )
        );

        assertThrows(

                NullPointerException.class,

                () -> service.findEffectivePermissions(

                    null,

                    USER_ID
                )
        );
    }


    // =====================================================
    // 10. SQL DE AUTORIZACION INDIVIDUAL
    // =====================================================

    @Test
    void checksAllRequiredAuthorizationConditions()
            throws SQLException {

        configureBooleanResult(true);

        service.hasPermission(

                connection,

                USER_ID,

                CONSULT_PERMISSION
        );

        String sql = captureSql();

        assertTrue(
                sql.contains("SELECT EXISTS")
        );

        assertAuthorizationConditions(sql);

        assertTrue(
                sql.contains("AND p.codigo = ?")
        );

        assertFalse(
                sql.contains(CONSULT_PERMISSION)
        );
    }


    // =====================================================
    // 11. SQL PARA LISTADO DE PERMISOS
    // =====================================================

    @Test
    void appliesSameConditionsToPermissionList()
            throws SQLException {

        when(result.next())
                .thenReturn(false);

        service.findEffectivePermissions(

                connection,

                USER_ID
        );

        String sql = captureSql();

        assertTrue(
                sql.contains("SELECT DISTINCT p.codigo")
        );

        assertAuthorizationConditions(sql);

        assertTrue(
                sql.contains("ORDER BY p.codigo")
        );
    }


    // =====================================================
    // 12. RESULTADO DE AUTORIZACION AUSENTE
    // =====================================================

    @Test
    void rejectsMissingBooleanResult()
            throws SQLException {

        when(result.next())
                .thenReturn(false);

        assertThrows(

                SQLException.class,

                () -> service.hasPermission(

                    connection,

                    USER_ID,

                    CONSULT_PERMISSION
                )
        );

        verify(result).close();

        verify(statement).close();
    }


    // =====================================================
    // 13. RESULTADO BOOLEANO NULO
    // =====================================================

    @Test
    void rejectsNullBooleanResult()
            throws SQLException {

        when(result.next())
                .thenReturn(true, false);

        when(result.wasNull())
                .thenReturn(true);

        assertThrows(

                SQLException.class,

                () -> service.hasPermission(

                    connection,

                    USER_ID,

                    CONSULT_PERMISSION
                )
        );
    }


    // =====================================================
    // 14. RESULTADO MULTIPLE INESPERADO
    // =====================================================

    @Test
    void rejectsMultipleBooleanRows()
            throws SQLException {

        when(result.next())
                .thenReturn(true, true);

        when(result.getBoolean(1))
                .thenReturn(true);

        assertThrows(

                SQLException.class,

                () -> service.hasPermission(

                    connection,

                    USER_ID,

                    CONSULT_PERMISSION
                )
        );
    }


    // =====================================================
    // 15. PERMISO PERSISTIDO INVALIDO
    // =====================================================

    @Test
    void rejectsMalformedPersistedPermission()
            throws SQLException {

        when(result.next())
                .thenReturn(true, false);

        when(result.getString(1))
                .thenReturn("CORE.*");

        assertThrows(

                SQLException.class,

                () -> service.findEffectivePermissions(

                    connection,

                    USER_ID
                )
        );

        verify(result).close();

        verify(statement).close();
    }


    // =====================================================
    // 16. ERROR JDBC NO CONCEDE ACCESO
    // =====================================================

    @Test
    void propagatesDatabaseFailure()
            throws SQLException {

        SQLException simulated =
                new SQLException(

                    "Error JDBC ficticio",

                    "08006"
                );

        when(statement.executeQuery())
                .thenThrow(simulated);

        SQLException actual = assertThrows(

                SQLException.class,

                () -> service.hasPermission(

                    connection,

                    USER_ID,

                    CONSULT_PERMISSION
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
    // 17. CONSULTAR SIN CACHE
    // =====================================================

    @Test
    void queriesCurrentPermissionsEveryTime()
            throws SQLException {

        when(result.next())

                .thenReturn(

                    true,

                    false,

                    true,

                    false
                );

        when(result.getBoolean(1))

                .thenReturn(
                    true,
                    false
                );

        assertTrue(

            service.hasPermission(

                connection,

                USER_ID,

                CONSULT_PERMISSION
            )
        );

        assertFalse(

            service.hasPermission(

                connection,

                USER_ID,

                CONSULT_PERMISSION
            )
        );

        verify(statement, times(2))
                .executeQuery();

        verify(connection, times(2))
                .prepareStatement(anyString());
    }


    // =====================================================
    // METODOS AUXILIARES
    // =====================================================

    private void configureBooleanResult(
            boolean allowed)
            throws SQLException {

        when(result.next())

                .thenReturn(
                    true,
                    false
                );

        when(result.getBoolean(1))

                .thenReturn(allowed);

        when(result.wasNull())

                .thenReturn(false);
    }

    private String captureSql()
            throws SQLException {

        var captor =
                ArgumentCaptor.forClass(
                    String.class
                );

        verify(connection)
                .prepareStatement(
                    captor.capture()
                );

        return captor.getValue();
    }

    private static void assertAuthorizationConditions(
            String sql) {

        assertTrue(
                sql.contains(
                    "FROM seguridad.tb_usuario u"
                )
        );

        assertTrue(
                sql.contains(
                    "JOIN seguridad.tb_usuario_rol ur"
                )
        );

        assertTrue(
                sql.contains(
                    "ON ur.usuario_id = u.id"
                )
        );

        assertTrue(
                sql.contains(
                    "JOIN seguridad.tb_rol r"
                )
        );

        assertTrue(
                sql.contains(
                    "ON r.id = ur.rol_id"
                )
        );

        assertTrue(
                sql.contains(
                    "JOIN seguridad.tb_rol_permiso rp"
                )
        );

        assertTrue(
                sql.contains(
                    "ON rp.rol_id = r.id"
                )
        );

        assertTrue(
                sql.contains(
                    "JOIN seguridad.tb_permiso p"
                )
        );

        assertTrue(
                sql.contains(
                    "ON p.id = rp.permiso_id"
                )
        );

        assertTrue(
                sql.contains("WHERE u.id = ?")
        );

        assertTrue(
                sql.contains("u.habilitado = TRUE")
        );

        assertTrue(
                sql.contains("ur.revocado_en IS NULL")
        );

        assertTrue(
                sql.contains("r.habilitado = TRUE")
        );

        assertTrue(
                sql.contains("p.habilitado = TRUE")
        );

        assertTrue(
                sql.contains(
                    "FROM core.tb_instalacion i"
                )
        );

        assertTrue(
                sql.contains("i.id = 1")
        );

        assertTrue(
                sql.contains(
                    "i.estado = 'OPERATIVO'"
                )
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

        verify(statement, never())
                .executeUpdate();
    }
}
