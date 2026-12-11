
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.security.GeneralSecurityException;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class TotpKeyIdentityServiceTests {

    // =====================================================
    // 1. DATOS FICTICIOS
    // =====================================================

    private static final UUID INSTALLATION =
            UUID.fromString(
                "00000000-0000-4000-8000-000000000001"
            );

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private static final int VERSION = 1;

    private TotpKeyIdentityService service;

    private TotpKeyProvider keyProvider;

    private TotpKeyVerifierService verifierService;

    private Connection connection;

    private PreparedStatement installationStatement;

    private PreparedStatement preconditionsStatement;

    private PreparedStatement insertStatement;

    private PreparedStatement identityStatement;

    private ResultSet installationResult;

    private ResultSet preconditionsResult;

    private ResultSet identityResult;

    private byte[] key;

    private byte[] storedVerifier;


    // =====================================================
    // 2. PREPARACION
    //
    // Se utiliza el verificador criptografico real.
    // JDBC y el proveedor de claves son simulados.
    // =====================================================

    @BeforeEach
    void setUp() throws Exception {

        keyProvider = mock(TotpKeyProvider.class);

        verifierService =
                new TotpKeyVerifierService();

        service = new TotpKeyIdentityService(
                keyProvider,
                verifierService
        );

        connection = mock(Connection.class);

        installationStatement =
                mock(PreparedStatement.class);

        preconditionsStatement =
                mock(PreparedStatement.class);

        insertStatement =
                mock(PreparedStatement.class);

        identityStatement =
                mock(PreparedStatement.class);

        installationResult =
                mock(ResultSet.class);

        preconditionsResult =
                mock(ResultSet.class);

        identityResult =
                mock(ResultSet.class);

        key = new byte[32];

        for (int i = 0; i < key.length; i++) {

            key[i] = (byte) (i + 1);
        }

        storedVerifier =
                verifierService.createVerifier(
                    INSTALLATION,
                    VERSION,
                    key
                );

        when(keyProvider.currentKeyVersion())
                .thenReturn(VERSION);

        when(keyProvider.loadKey(
                INSTALLATION,
                VERSION))

                .thenReturn(key);


        // Transaccion de escritura.

        when(connection.isReadOnly())
                .thenReturn(false);

        when(connection.getAutoCommit())
                .thenReturn(false);

        when(connection.getTransactionIsolation())
                .thenReturn(
                    Connection.TRANSACTION_READ_COMMITTED
                );


        // Seleccion de sentencias SQL.

        when(connection.prepareStatement(anyString()))
                .thenAnswer(invocation -> {

                    String sql =
                            invocation.getArgument(0);

                    if (sql.contains(
                            "FROM core.tb_instalacion")) {

                        return installationStatement;
                    }

                    if (sql.contains("SELECT EXISTS")) {

                        return preconditionsStatement;
                    }

                    if (sql.contains(
                            "INSERT INTO seguridad.tb_clave_totp")) {

                        return insertStatement;
                    }

                    if (sql.contains(
                            "FROM seguridad.tb_clave_totp k")) {

                        return identityStatement;
                    }

                    throw new AssertionError(
                        "Sentencia SQL inesperada"
                    );
                });


        // Instalacion pendiente.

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


        // Registro inicial vacio.

        when(preconditionsStatement.executeQuery())
                .thenReturn(preconditionsResult);

        when(preconditionsResult.next())
                .thenReturn(true, false);

        when(preconditionsResult.getBoolean(1))
                .thenReturn(false);

        when(preconditionsResult.getBoolean(2))
                .thenReturn(false);


        // Insercion correcta.

        when(insertStatement.executeUpdate())
                .thenReturn(1);


        // Identidad criptografica existente.

        when(identityStatement.executeQuery())
                .thenReturn(identityResult);

        when(identityResult.next())
                .thenReturn(true, false);

        when(identityResult.getString(1))
                .thenReturn(
                    TotpKeyVerifierService.SCHEME
                );

        when(identityResult.getBytes(2))
                .thenReturn(storedVerifier);
    }


    // =====================================================
    // 3. REGISTRO INICIAL CORRECTO
    // =====================================================

    @Test
    void registersExistingKeyIdentity()
            throws Exception {

        byte[] expected = storedVerifier.clone();

        // Comprobar el verificador en el momento de
        // entregarlo a JDBC, antes de limpiar el arreglo.

        doAnswer(invocation -> {

            byte[] actual =
                    invocation.getArgument(1);

            assertArrayEquals(expected, actual);

            return null;

        }).when(insertStatement)
          .setBytes(eq(4), any(byte[].class));

        register();

        verify(insertStatement)
                .setInt(1, VERSION);

        verify(insertStatement)
                .setObject(2, INSTALLATION);

        verify(insertStatement)
                .setString(
                    3,
                    "HMAC_SHA256_V1"
                );

        var order = inOrder(
                installationStatement,
                preconditionsStatement,
                keyProvider,
                insertStatement
        );

        order.verify(installationStatement)
                .executeQuery();

        order.verify(preconditionsStatement)
                .executeQuery();

        order.verify(keyProvider)
                .currentKeyVersion();

        order.verify(keyProvider)
                .loadKey(INSTALLATION, VERSION);

        order.verify(insertStatement)
                .executeUpdate();

        verify(connection).prepareStatement(
                argThat(sql ->

                    sql.contains(
                        "FROM core.tb_instalacion"
                    )

                    && sql.contains("FOR UPDATE")
                )
        );

        verify(insertStatement)
                .setQueryTimeout(5);

        var captor =
                ArgumentCaptor.forClass(byte[].class);

        verify(insertStatement)
                .setBytes(eq(4), captor.capture());

        assertCleared(key);

        assertCleared(captor.getValue());

        verify(insertStatement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 4. IDENTIFICADORES INVALIDOS
    // =====================================================

    @Test
    void rejectsInvalidInstallationIds() {

        for (UUID invalid : new UUID[] {
                null, ZERO_UUID
        }) {

            assertThrows(
                IllegalArgumentException.class,
                () -> service.registerInitial(
                    connection,
                    invalid
                )
            );

            assertThrows(
                IllegalArgumentException.class,
                () -> service.loadVerifiedKey(
                    connection,
                    invalid,
                    VERSION
                )
            );
        }

        verifyNoInteractions(connection);

        verifyNoInteractions(keyProvider);
    }


    // =====================================================
    // 5. REGISTRO EN CONEXION DE SOLO LECTURA
    // =====================================================

    @Test
    void rejectsReadOnlyRegistration()
            throws SQLException {

        when(connection.isReadOnly())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 6. REGISTRO CON AUTOCOMMIT
    // =====================================================

    @Test
    void rejectsAutoCommitRegistration()
            throws SQLException {

        when(connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 7. AISLAMIENTO INCORRECTO
    // =====================================================

    @Test
    void rejectsIncorrectTransactionIsolation()
            throws SQLException {

        when(connection.getTransactionIsolation())
                .thenReturn(
                    Connection.TRANSACTION_REPEATABLE_READ
                );

        assertThrows(
                SQLException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 8. INSTALACION AUSENTE
    // =====================================================

    @Test
    void rejectsMissingInstallation()
            throws SQLException {

        when(installationResult.next())
                .thenReturn(false);

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 9. INSTALACION INCORRECTA
    // =====================================================

    @Test
    void rejectsWrongInstallation()
            throws SQLException {

        when(installationResult.getObject(
                1, UUID.class))

                .thenReturn(UUID.randomUUID());

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 10. INSTALACION OPERATIVA
    // =====================================================

    @Test
    void rejectsOperationalInstallation()
            throws SQLException {

        when(installationResult.getString(2))
                .thenReturn("OPERATIVO");

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 11. IDENTIDAD PREVIA
    // =====================================================

    @Test
    void rejectsPreviouslyRegisteredIdentity()
            throws SQLException {

        when(preconditionsResult.getBoolean(1))
                .thenReturn(true);

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 12. AUTENTICADORES PREVIOS
    // =====================================================

    @Test
    void rejectsExistingAuthenticators()
            throws SQLException {

        when(preconditionsResult.getBoolean(2))
                .thenReturn(true);

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        verifyNoRegistration();
    }


    // =====================================================
    // 13. VERSION INICIAL INCORRECTA
    // =====================================================

    @Test
    void rejectsUnsupportedInitialVersion()
            throws Exception {

        when(keyProvider.currentKeyVersion())
                .thenReturn(2);

        assertThrows(
                GeneralSecurityException.class,
                this::register
        );

        verify(keyProvider, never())
                .loadKey(any(UUID.class), anyInt());

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 14. ERROR DE BOVEDA DURANTE REGISTRO
    // =====================================================

    @Test
    void propagatesRegistrationVaultFailure()
            throws Exception {

        IOException simulated =
                new IOException(
                    "Error ficticio de boveda"
                );

        when(keyProvider.loadKey(
                INSTALLATION,
                VERSION))

                .thenThrow(simulated);

        assertSame(
                simulated,
                assertThrows(
                    IOException.class,
                    this::register
                )
        );

        verifyNoInteractions(insertStatement);

        verifyTransactionOwnership();
    }


    // =====================================================
    // 15. CLAVE RECUPERADA INVALIDA
    // =====================================================

    @Test
    void clearsInvalidRegistrationKey()
            throws Exception {

        byte[] invalid = new byte[31];

        Arrays.fill(invalid, (byte) 7);

        when(keyProvider.loadKey(
                INSTALLATION,
                VERSION))

                .thenReturn(invalid);

        assertThrows(
                GeneralSecurityException.class,
                this::register
        );

        assertCleared(invalid);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 16. CONFLICTO DE REGISTRO
    // =====================================================

    @Test
    void rejectsRegistrationConflict()
            throws Exception {

        when(insertStatement.executeUpdate())
                .thenReturn(0);

        assertThrows(
                IllegalStateException.class,
                this::register
        );

        assertCleared(key);

        verifyVerifierClearedAfterInsert();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 17. ERROR JDBC DURANTE REGISTRO
    // =====================================================

    @Test
    void clearsSensitiveArraysAfterInsertFailure()
            throws Exception {

        SQLException simulated =
                new SQLException(
                    "Error ficticio de insercion",
                    "08006"
                );

        when(insertStatement.executeUpdate())
                .thenThrow(simulated);

        assertSame(
                simulated,
                assertThrows(
                    SQLException.class,
                    this::register
                )
        );

        assertCleared(key);

        verifyVerifierClearedAfterInsert();

        verify(insertStatement).close();

        verifyTransactionOwnership();
    }


    // =====================================================
    // 18. RECUPERAR LA MISMA CLAVE VERIFICADA
    // =====================================================

    @Test
    void returnsVerifiedKeyWithoutReloading()
            throws Exception {

        // La verificacion admite una conexion de lectura.

        when(connection.isReadOnly())
                .thenReturn(true);

        when(connection.getAutoCommit())
                .thenReturn(true);

        byte[] expected = key.clone();

        byte[] actual = load();

        try {

            assertSame(key, actual);

            assertArrayEquals(expected, actual);

            assertCleared(storedVerifier);

            verify(keyProvider, times(1))
                    .loadKey(INSTALLATION, VERSION);

            verify(keyProvider, never())
                    .currentKeyVersion();

            verify(identityStatement)
                    .setInt(1, VERSION);

            verify(identityStatement)
                    .setObject(2, INSTALLATION);

            verify(identityStatement)
                    .setQueryTimeout(5);

            verify(connection).prepareStatement(
                argThat(sql ->

                    sql.contains(
                        "k.version_clave = ?"
                    )

                    && sql.contains(
                        "i.uuid_instalacion = ?"
                    )

                    && sql.contains("i.id = 1")
                )
            );

            verify(identityResult).close();

            verify(identityStatement).close();

            verifyNoInteractions(insertStatement);

            verifyTransactionOwnership();

        } finally {

            Arrays.fill(actual, (byte) 0);
        }
    }


    // =====================================================
    // 19. IDENTIDAD NO REGISTRADA
    // =====================================================

    @Test
    void rejectsUnregisteredKeyWithoutAutoRegistration()
            throws Exception {

        when(identityResult.next())
                .thenReturn(false);

        assertThrows(
                GeneralSecurityException.class,
                this::load
        );

        verifyNoInteractions(keyProvider);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 20. ESQUEMA CRIPTOGRAFICO DESCONOCIDO
    // =====================================================

    @Test
    void rejectsUnknownVerifierScheme()
            throws Exception {

        when(identityResult.getString(1))
                .thenReturn("UNKNOWN");

        assertThrows(
                GeneralSecurityException.class,
                this::load
        );

        assertCleared(storedVerifier);

        verifyNoInteractions(keyProvider);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 21. VERIFICADOR PERSISTIDO INVALIDO
    // =====================================================

    @Test
    void rejectsMalformedStoredVerifier()
            throws Exception {

        byte[] invalid = new byte[31];

        Arrays.fill(invalid, (byte) 7);

        when(identityResult.getBytes(2))
                .thenReturn(invalid);

        assertThrows(
                GeneralSecurityException.class,
                this::load
        );

        assertCleared(invalid);

        verifyNoInteractions(keyProvider);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 22. CLAVE DIFERENTE A LA REGISTRADA
    // =====================================================

    @Test
    void rejectsAndClearsSubstitutedKey()
            throws Exception {

        key[0] ^= 1;

        assertThrows(
                GeneralSecurityException.class,
                this::load
        );

        assertCleared(key);

        assertCleared(storedVerifier);

        verify(keyProvider, times(1))
                .loadKey(INSTALLATION, VERSION);

        verifyNoInteractions(insertStatement);

        verifyTransactionOwnership();
    }


    // =====================================================
    // 23. ERROR DE BOVEDA DURANTE VERIFICACION
    // =====================================================

    @Test
    void clearsStoredVerifierAfterVaultFailure()
            throws Exception {

        GeneralSecurityException simulated =
                new GeneralSecurityException(
                    "Error ficticio de recuperacion"
                );

        when(keyProvider.loadKey(
                INSTALLATION,
                VERSION))

                .thenThrow(simulated);

        assertSame(
                simulated,
                assertThrows(
                    GeneralSecurityException.class,
                    this::load
                )
        );

        assertCleared(storedVerifier);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 24. CLAVE INVALIDA DURANTE VERIFICACION
    // =====================================================

    @Test
    void rejectsMalformedRecoveredKey()
            throws Exception {

        byte[] invalid = new byte[33];

        Arrays.fill(invalid, (byte) 9);

        when(keyProvider.loadKey(
                INSTALLATION,
                VERSION))

                .thenReturn(invalid);

        assertThrows(
                GeneralSecurityException.class,
                this::load
        );

        assertCleared(invalid);

        assertCleared(storedVerifier);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 25. IDENTIDADES MULTIPLES INESPERADAS
    // =====================================================

    @Test
    void rejectsUnexpectedMultipleIdentities()
            throws Exception {

        when(identityResult.next())
                .thenReturn(true, true);

        assertThrows(
                SQLException.class,
                this::load
        );

        assertCleared(storedVerifier);

        verifyNoInteractions(keyProvider);

        verifyNoInteractions(insertStatement);
    }


    // =====================================================
    // 26. VERSIONES INVALIDAS
    // =====================================================

    @Test
    void rejectsInvalidKeyVersions() {

        for (int invalid : new int[] {

                0,

                -1,

                Integer.MIN_VALUE

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.loadVerifiedKey(
                    connection,
                    INSTALLATION,
                    invalid
                )
            );
        }

        verifyNoInteractions(connection);

        verifyNoInteractions(keyProvider);
    }


    // =====================================================
    // 27. METODOS AUXILIARES
    // =====================================================

    private void register() throws Exception {

        service.registerInitial(
                connection,
                INSTALLATION
        );
    }

    private byte[] load() throws Exception {

        return service.loadVerifiedKey(
                connection,
                INSTALLATION,
                VERSION
        );
    }

    private static void assertCleared(byte[] value) {

        assertArrayEquals(
                new byte[value.length],
                value
        );
    }

    private void verifyNoRegistration() {

        verifyNoInteractions(keyProvider);

        verifyNoInteractions(insertStatement);
    }

    private void verifyVerifierClearedAfterInsert()
            throws SQLException {

        var captor =
                ArgumentCaptor.forClass(byte[].class);

        verify(insertStatement)
                .setBytes(eq(4), captor.capture());

        assertCleared(captor.getValue());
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
