
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.local.LocalPasswordService;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LocalCredentialServiceTests {

    private static final UUID INSTALLATION_ID =
            UUID.randomUUID();

    private static final long USER_ID = 20L;

    private static final LocalPasswordService PASSWORD_SERVICE =
            new LocalPasswordService();

    // Contrasena exclusivamente ficticia para pruebas.

    private static final String PASSWORD_HASH =
            PASSWORD_SERVICE.hash(
                "Contrasena ficticia de prueba APP POLI"
            );

    private final LocalCredentialService service =
            new LocalCredentialService(
                PASSWORD_SERVICE
            );

    private final Connection connection =
            mock(Connection.class);

    private final PreparedStatement installationStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement userStatement =
            mock(PreparedStatement.class);

    private final PreparedStatement credentialStatement =
            mock(PreparedStatement.class);

    private final ResultSet installationResult =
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
                contains("FROM core.tb_instalacion")))
                .thenReturn(installationStatement);

        when(connection.prepareStatement(
                contains("FROM seguridad.tb_usuario")))
                .thenReturn(userStatement);

        when(connection.prepareStatement(
                contains("INSERT INTO seguridad.tb_credencial_local")))
                .thenReturn(credentialStatement);

        when(installationStatement.executeQuery())
                .thenReturn(installationResult);

        when(installationResult.next())
                .thenReturn(true);

        when(installationResult.getObject(
                1,
                UUID.class))
                .thenReturn(INSTALLATION_ID);

        when(installationResult.getString(2))
                .thenReturn(
                    "PENDIENTE_CONFIGURACION"
                );

        when(userStatement.executeQuery())
                .thenReturn(userResult);

        when(userResult.next())
                .thenReturn(true);

        when(userResult.getBoolean(1))
                .thenReturn(false);

        when(userResult.wasNull())
                .thenReturn(false);

        when(credentialStatement.executeUpdate())
                .thenReturn(1);
    }

    private void stage() throws SQLException {

        service.stageInitial(

            connection,

            INSTALLATION_ID,

            USER_ID,

            PASSWORD_HASH
        );
    }

    // =====================================================
    // 1. REGISTRO CORRECTO
    // =====================================================

    @Test
    void stageInitialCredentialSuccessfully()
            throws Exception {

        stage();

        verify(userStatement)
            .setLong(1, USER_ID);

        verify(credentialStatement)
            .setLong(1, USER_ID);

        verify(credentialStatement)
            .setString(2, PASSWORD_HASH);

        verify(connection)
            .prepareStatement(
                contains("'PENDIENTE_ACTIVACION'")
            );

        var order = inOrder(

            installationStatement,

            userStatement,

            credentialStatement
        );

        order.verify(installationStatement)
                .executeQuery();

        order.verify(userStatement)
                .executeQuery();

        order.verify(credentialStatement)
                .executeUpdate();

        verifyTransactionOwnership();
    }

    // =====================================================
    // 2. RECHAZAR HASH INVALIDO
    // =====================================================

    @Test
    void rejectInvalidPasswordHash()
            throws Exception {

        for (String invalid : new String[] {

            null,

            "",

            "contrasena-en-texto-plano",

            "$argon2id$incorrecto",

            PASSWORD_HASH.replace(
                "m=65536",
                "m=999999999"
            )
        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.stageInitial(

                    connection,

                    INSTALLATION_ID,

                    USER_ID,

                    invalid
                )
            );
        }

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 3. IDENTIFICADOR INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidUserId()
            throws Exception {

        for (long userId : new long[] { 0L, -1L }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.stageInitial(

                    connection,

                    INSTALLATION_ID,

                    userId,

                    PASSWORD_HASH
                )
            );
        }

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 4. CONEXION DE SOLO LECTURA
    // =====================================================

    @Test
    void rejectReadOnlyConnection()
            throws Exception {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(
            SQLException.class,
            this::stage
        );

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 5. CONEXION CON AUTO-COMMIT
    // =====================================================

    @Test
    void rejectAutoCommitConnection()
            throws Exception {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
            SQLException.class,
            this::stage
        );

        verify(connection, never())
            .prepareStatement(anyString());
    }

    // =====================================================
    // 6. INSTALACION NO ENCONTRADA
    // =====================================================

    @Test
    void rejectMissingInstallation()
            throws Exception {

        when(installationResult.next())
                .thenReturn(false);

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 7. UUID INCORRECTO
    // =====================================================

    @Test
    void rejectWrongInstallation()
            throws Exception {

        when(installationResult.getObject(
                1,
                UUID.class))
                .thenReturn(UUID.randomUUID());

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 8. INSTALACION OPERATIVA
    // =====================================================

    @Test
    void rejectOperationalInstallation()
            throws Exception {

        when(installationResult.getString(2))
                .thenReturn("OPERATIVO");

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 9. USUARIO NO ENCONTRADO
    // =====================================================

    @Test
    void rejectMissingUser()
            throws Exception {

        when(userResult.next())
                .thenReturn(false);

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 10. USUARIO YA HABILITADO
    // =====================================================

    @Test
    void rejectEnabledUser()
            throws Exception {

        when(userResult.getBoolean(1))
                .thenReturn(true);

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 11. ESTADO DE USUARIO NO VERIFICADO
    // =====================================================

    @Test
    void rejectNullUserStatus()
            throws Exception {

        when(userResult.wasNull())
                .thenReturn(true);

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyNoCredentialInsertion();
    }

    // =====================================================
    // 12. CREDENCIAL DUPLICADA
    // =====================================================

    @Test
    void rejectExistingCredential()
            throws Exception {

        when(credentialStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(
            IllegalStateException.class,
            this::stage
        );

        verifyTransactionOwnership();
    }

    // =====================================================
    // 13. PROPAGAR ERROR SQL
    // =====================================================

    @Test
    void propagateSqlFailure()
            throws Exception {

        when(credentialStatement.executeUpdate())
                .thenThrow(
                    new SQLException(
                        "Error ficticio de persistencia"
                    )
                );

        assertThrows(
            SQLException.class,
            this::stage
        );

        verifyTransactionOwnership();
    }

    // =====================================================
    // 14. ADMITIR DISTINTOS USUARIOS
    // =====================================================

    @Test
    void allowCredentialsForMultipleUsers()
            throws Exception {

        String secondHash =
                PASSWORD_SERVICE.hash(
                    "Otra contrasena ficticia para pruebas"
                );

        service.stageInitial(

            connection,

            INSTALLATION_ID,

            20L,

            PASSWORD_HASH
        );

        service.stageInitial(

            connection,

            INSTALLATION_ID,

            21L,

            secondHash
        );

        verify(credentialStatement)
            .setLong(1, 20L);

        verify(credentialStatement)
            .setLong(1, 21L);

        verify(credentialStatement)
            .setString(2, PASSWORD_HASH);

        verify(credentialStatement)
            .setString(2, secondHash);

        verify(credentialStatement, times(2))
            .executeUpdate();

        verifyTransactionOwnership();
    }

    // =====================================================
    // UTILIDADES
    // =====================================================

    private void verifyNoCredentialInsertion()
            throws SQLException {

        verify(credentialStatement, never())
            .executeUpdate();
    }

    private void verifyTransactionOwnership()
            throws SQLException {

        verify(connection, never())
            .commit();

        verify(connection, never())
            .rollback();

        verify(connection, never())
            .close();

        verify(connection, never())
            .setAutoCommit(anyBoolean());

        verify(connection, never())
            .setReadOnly(anyBoolean());

        verify(connection, never())
            .setTransactionIsolation(anyInt());
    }
}
