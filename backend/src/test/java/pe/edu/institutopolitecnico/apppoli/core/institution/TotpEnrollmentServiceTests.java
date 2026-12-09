package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpKeyProvider;
import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpSecretCryptoService;
import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;

import java.time.Instant;

import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class TotpEnrollmentServiceTests {

    private static final UUID INSTALLATION_ID =
            UUID.fromString(
                "d0efaf1f-d1c6-4dca-9c31-5ad13726c3a1"
            );

    private static final UUID AUTHENTICATOR_ID =
            UUID.fromString(
                "3857f12f-38af-4f90-bd8c-436bc3f37e08"
            );

    private static final long USER_ID = 24L;

    private static final int KEY_VERSION = 3;

    private static final Instant SERVER_NOW =
            Instant.ofEpochSecond(59L);

    private static final String VALID_CODE = "287082";

    private Fixture fixture;

    @BeforeEach
    void setUp() throws Exception {

        fixture = new Fixture();
    }

    @AfterEach
    void clearSensitiveFixtures() {

        fixture.clear();
    }

    @Test
    void stageInitialAuthenticatorEncryptsAndPersistsSecret()
            throws Exception {

        byte[] suppliedSecret =
                fixture.secret.clone();

        byte[] expectedSecret =
                fixture.secret.clone();

        fixture.service.stageInitial(
                fixture.connection,
                INSTALLATION_ID,
                USER_ID,
                AUTHENTICATOR_ID,
                suppliedSecret
        );

        assertArrayEquals(
                new byte[TotpService.SECRET_LENGTH],
                suppliedSecret
        );

        verify(fixture.keyProvider).loadKey(
                INSTALLATION_ID,
                KEY_VERSION
        );
        assertArrayEquals(
                new byte[fixture.testKey.length],
                fixture.lastLoadedKey.get()
        );

        verify(fixture.insertStatement).setObject(
                1,
                AUTHENTICATOR_ID
        );
        verify(fixture.insertStatement).setLong(2, USER_ID);
        verify(fixture.insertStatement).setInt(5, KEY_VERSION);
        verify(fixture.insertStatement).setString(6, "SHA1");
        verify(fixture.insertStatement).setShort(7, (short) 6);
        verify(fixture.insertStatement).setShort(8, (short) 30);
        verify(fixture.insertStatement).setString(
                9,
                "PENDIENTE_CONFIRMACION"
        );
        verify(fixture.installationStatement).setQueryTimeout(5);
        verify(fixture.adminStatement).setQueryTimeout(5);
        verify(fixture.credentialStatement).setQueryTimeout(5);
        verify(fixture.existingAuthenticatorStatement).setQueryTimeout(5);
        verify(fixture.insertStatement).setQueryTimeout(5);

        byte[] decrypted =
                fixture.cryptoService.decrypt(
                    new TotpSecretCryptoService.Context(
                        INSTALLATION_ID,
                        AUTHENTICATOR_ID,
                        USER_ID,
                        KEY_VERSION
                    ),
                    fixture.testKey,
                    new TotpSecretCryptoService.EncryptedSecret(
                        fixture.insertedNonce.get(),
                        fixture.insertedCiphertext.get()
                    )
                );

        try {

            assertArrayEquals(expectedSecret, decrypted);
            assertFalse(
                Arrays.equals(
                    expectedSecret,
                    fixture.insertedCiphertext.get()
                )
            );

        } finally {

            Arrays.fill(expectedSecret, (byte) 0);
            Arrays.fill(decrypted, (byte) 0);
        }

        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsWrongInstallationDuringPreparation()
            throws Exception {

        fixture.databaseInstallationId =
                UUID.randomUUID();

        byte[] secret = fixture.secret.clone();

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(secret)
        );

        assertArrayEquals(
                new byte[TotpService.SECRET_LENGTH],
                secret
        );

        verify(fixture.adminStatement, never())
                .executeQuery();
        verify(fixture.keyProvider, never())
                .loadKey(any(UUID.class), anyInt());
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsUserThatIsNotTheInitialAdministrator()
            throws Exception {

        fixture.adminExists = false;

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.credentialStatement, never())
                .executeQuery();
        verify(fixture.insertStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsEnabledInitialAdministrator()
            throws Exception {

        fixture.adminEnabled = true;

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.credentialStatement, never())
                .executeQuery();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsMissingLocalCredential()
            throws Exception {

        fixture.credentialExists = false;

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.existingAuthenticatorStatement, never())
                .executeQuery();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsCredentialNotPendingActivation()
            throws Exception {

        fixture.credentialState = "ACTIVA";

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.existingAuthenticatorStatement, never())
                .executeQuery();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsReadOnlyConnection()
            throws Exception {

        when(fixture.connection.isReadOnly())
                .thenReturn(true);

        byte[] secret = fixture.secret.clone();

        assertThrows(
                SQLException.class,
                () -> fixture.stage(secret)
        );

        assertArrayEquals(
                new byte[TotpService.SECRET_LENGTH],
                secret
        );

        verify(fixture.connection, never())
                .prepareStatement(anyString());
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsAutoCommitConnection()
            throws Exception {

        when(fixture.connection.getAutoCommit())
                .thenReturn(true);

        assertThrows(
                SQLException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.connection, never())
                .prepareStatement(anyString());
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsExistingAuthenticatorWithoutOverwritingIt()
            throws Exception {

        fixture.existingAuthenticator = true;

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.keyProvider, never())
                .loadKey(any(UUID.class), anyInt());
        verify(fixture.insertStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsInvalidInstallationState()
            throws Exception {

        fixture.installationState = "CONFIGURADA";

        assertThrows(
                IllegalStateException.class,
                () -> fixture.stage(fixture.secret.clone())
        );

        verify(fixture.adminStatement, never())
                .executeQuery();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void confirmsPendingAuthenticatorAndConsumesCodeInterval()
            throws Exception {

        fixture.confirm(VALID_CODE);

        verify(fixture.authenticatorStatement)
                .executeQuery();
        verify(fixture.updateStatement)
                .setLong(1, 1L);
        verify(fixture.updateStatement)
                .setObject(2, AUTHENTICATOR_ID);
        verify(fixture.updateStatement)
                .setLong(3, USER_ID);
        verify(fixture.updateStatement)
                .executeUpdate();
        verify(fixture.installationStatement).setQueryTimeout(5);
        verify(fixture.adminStatement).setQueryTimeout(5);
        verify(fixture.credentialStatement).setQueryTimeout(5);
        verify(fixture.authenticatorStatement).setQueryTimeout(5);
        verify(fixture.updateStatement).setQueryTimeout(5);
        assertTrue(
                fixture.updateSql.get().contains(
                    "confirmado_en = server_time.confirmed_at"
                )
        );
        assertTrue(
                fixture.updateSql.get().contains(
                    "actualizado_en = server_time.confirmed_at"
                )
        );
        assertTrue(
                fixture.updateSql.get().contains(
                    "vence_confirmacion_en > server_time.confirmed_at"
                )
        );
        assertArrayEquals(
                new byte[fixture.testKey.length],
                fixture.lastLoadedKey.get()
        );

        verify(fixture.credentialStatement, never())
                .executeUpdate();
        verify(fixture.connection, never())
                .prepareStatement(contains("UPDATE seguridad.tb_usuario"));
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsAuthenticatorForDifferentUser()
            throws Exception {

        fixture.authenticatorExists = false;

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.keyProvider, never())
                .loadKey(any(UUID.class), anyInt());
        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsWrongTotpCode()
            throws Exception {

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm("000000")
        );

        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsExpiredAuthenticator()
            throws Exception {

        fixture.expiresAt =
                Timestamp.from(SERVER_NOW);

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.keyProvider, never())
                .loadKey(any(UUID.class), anyInt());
        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsConfirmationBindingLongerThanTenMinutes()
            throws Exception {

        fixture.expiresAt =
                Timestamp.from(Instant.ofEpochSecond(601L));

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsBindingCreatedInTheFuture()
            throws Exception {

        fixture.createdAt =
                Timestamp.from(Instant.ofEpochSecond(60L));

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsCodeReuseAfterAuthenticatorActivation()
            throws Exception {

        doAnswer(invocation -> {
            fixture.authenticatorState = "ACTIVO";
            return 1;
        }).when(fixture.updateStatement).executeUpdate();

        fixture.confirm(VALID_CODE);

        assertThrows(
                IllegalStateException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.updateStatement, times(1))
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void failsWhenEncryptionKeyIsUnavailable()
            throws Exception {

        when(fixture.keyProvider.loadKey(
                INSTALLATION_ID,
                KEY_VERSION
        )).thenThrow(
                new GeneralSecurityException(
                    "Fictitious unavailable test key"
                )
        );

        byte[] secret = fixture.secret.clone();

        assertThrows(
                GeneralSecurityException.class,
                () -> fixture.stage(secret)
        );

        assertArrayEquals(
                new byte[TotpService.SECRET_LENGTH],
                secret
        );

        verify(fixture.insertStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void failsWhenStoredEncryptionKeyVersionIsUnavailable()
            throws Exception {

        when(fixture.keyProvider.loadKey(
                INSTALLATION_ID,
                KEY_VERSION
        )).thenThrow(
                new GeneralSecurityException(
                    "Fictitious unavailable test key"
                )
        );

        assertThrows(
                GeneralSecurityException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsTamperedEncryptedSecret()
            throws Exception {

        fixture.storedCiphertext[0] ^= 1;

        assertThrows(
                GeneralSecurityException.class,
                () -> fixture.confirm(VALID_CODE)
        );

        verify(fixture.updateStatement, never())
                .executeUpdate();
        fixture.verifyTransactionOwnership();
    }

    @Test
    void propagatesSqlErrorsWithoutTakingTransactionOwnership()
            throws Exception {

        SQLException failure =
                new SQLException("Fictitious SQL failure");

        when(fixture.insertStatement.executeUpdate())
                .thenThrow(failure);

        SQLException thrown =
                assertThrows(
                    SQLException.class,
                    () -> fixture.stage(fixture.secret.clone())
                );

        assertSame(failure, thrown);
        fixture.verifyTransactionOwnership();
    }

    @Test
    void rejectsInvalidSecretLength()
            throws Exception {

        byte[] invalidSecret = new byte[5];

        assertThrows(
                IllegalArgumentException.class,
                () -> fixture.stage(invalidSecret)
        );

        assertArrayEquals(new byte[5], invalidSecret);
        verify(fixture.connection, never())
                .prepareStatement(anyString());
        fixture.verifyTransactionOwnership();
    }

    private static final class Fixture {

        private final byte[] testKey = new byte[32];

        private final byte[] secret =
                "12345678901234567890"
                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII);

        private final TotpService totpService =
                new TotpService();

        private final TotpSecretCryptoService cryptoService =
                new TotpSecretCryptoService();

        private final TotpKeyProvider keyProvider =
                mock(TotpKeyProvider.class);

        private final Connection connection =
                mock(Connection.class);

        private final PreparedStatement installationStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement adminStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement credentialStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement existingAuthenticatorStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement insertStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement authenticatorStatement =
                mock(PreparedStatement.class);

        private final PreparedStatement updateStatement =
                mock(PreparedStatement.class);

        private final ResultSet installationResult =
                mock(ResultSet.class);

        private final ResultSet adminResult =
                mock(ResultSet.class);

        private final ResultSet credentialResult =
                mock(ResultSet.class);

        private final ResultSet existingAuthenticatorResult =
                mock(ResultSet.class);

        private final ResultSet authenticatorResult =
                mock(ResultSet.class);

        private final AtomicReference<byte[]> insertedCiphertext =
                new AtomicReference<>();

        private final AtomicReference<byte[]> insertedNonce =
                new AtomicReference<>();

        private final AtomicReference<byte[]> lastLoadedKey =
                new AtomicReference<>();

        private final AtomicReference<String> updateSql =
                new AtomicReference<>();

        private final AtomicBoolean authResultWasNull =
                new AtomicBoolean();

        private final TotpEnrollmentService service =
                new TotpEnrollmentService(
                    totpService,
                    cryptoService,
                    keyProvider
                );

        private UUID databaseInstallationId =
                INSTALLATION_ID;

        private String installationState =
                "PENDIENTE_CONFIGURACION";

        private boolean adminExists = true;

        private boolean adminEnabled;

        private boolean credentialExists = true;

        private String credentialState =
                "PENDIENTE_ACTIVACION";

        private boolean existingAuthenticator;

        private boolean authenticatorExists = true;

        private String authenticatorState =
                "PENDIENTE_CONFIRMACION";

        private Timestamp createdAt =
                Timestamp.from(Instant.EPOCH);

        private Timestamp expiresAt =
                Timestamp.from(Instant.ofEpochSecond(600L));

        private byte[] storedCiphertext;

        private byte[] storedNonce;

        private Fixture() throws Exception {

            for (int index = 0;
                    index < testKey.length;
                    index++) {

                testKey[index] = (byte) index;
            }

            when(connection.isReadOnly())
                    .thenReturn(false);

            when(connection.getAutoCommit())
                    .thenReturn(false);

            when(connection.prepareStatement(anyString()))
                    .thenAnswer(invocation -> {
                        String sql = invocation.getArgument(0);

                        if (sql.contains(
                                "INSERT INTO seguridad.tb_autenticador_totp")) {

                            return insertStatement;
                        }

                        if (sql.contains(
                                "UPDATE seguridad.tb_autenticador_totp")) {

                            updateSql.set(sql);
                            return updateStatement;
                        }

                        if (sql.contains(
                                "clock_timestamp()")) {

                            return authenticatorStatement;
                        }

                        if (sql.contains(
                                "FROM seguridad.tb_autenticador_totp")) {

                            return existingAuthenticatorStatement;
                        }

                        if (sql.contains(
                                "FROM core.tb_instalacion")) {

                            return installationStatement;
                        }

                        if (sql.contains(
                                "FROM core.tb_administrador_inicial")) {

                            return adminStatement;
                        }

                        if (sql.contains(
                                "FROM seguridad.tb_credencial_local")) {

                            return credentialStatement;
                        }

                        throw new AssertionError(
                            "Consulta SQL no esperada en prueba"
                        );
                    });

            when(installationStatement.executeQuery())
                    .thenReturn(installationResult);
            when(installationResult.next())
                    .thenReturn(true);
            when(installationResult.getObject(
                    1,
                    UUID.class))
                    .thenAnswer(
                        invocation -> databaseInstallationId
                    );
            when(installationResult.getString(2))
                    .thenAnswer(invocation -> installationState);

            when(adminStatement.executeQuery())
                    .thenReturn(adminResult);
            when(adminResult.next())
                    .thenAnswer(invocation -> adminExists);
            when(adminResult.getBoolean(1))
                    .thenAnswer(invocation -> adminEnabled);
            when(adminResult.wasNull())
                    .thenReturn(false);

            when(credentialStatement.executeQuery())
                    .thenReturn(credentialResult);
            when(credentialResult.next())
                    .thenAnswer(invocation -> credentialExists);
            when(credentialResult.getString(1))
                    .thenAnswer(invocation -> credentialState);

            when(existingAuthenticatorStatement.executeQuery())
                    .thenReturn(existingAuthenticatorResult);
            when(existingAuthenticatorResult.next())
                    .thenAnswer(invocation -> existingAuthenticator);

            when(keyProvider.currentKeyVersion())
                    .thenReturn(KEY_VERSION);
            when(keyProvider.loadKey(
                    any(UUID.class),
                    anyInt()
            )).thenAnswer(
                    invocation -> {
                        byte[] loadedKey = testKey.clone();
                        lastLoadedKey.set(loadedKey);
                        return loadedKey;
                    }
            );

            doAnswer(invocation -> {
                insertedCiphertext.set(
                    ((byte[]) invocation.getArgument(1)).clone()
                );
                return null;
            }).when(insertStatement).setBytes(
                    eq(3),
                    any(byte[].class)
            );

            doAnswer(invocation -> {
                insertedNonce.set(
                    ((byte[]) invocation.getArgument(1)).clone()
                );
                return null;
            }).when(insertStatement).setBytes(
                    eq(4),
                    any(byte[].class)
            );

            when(insertStatement.executeUpdate())
                    .thenReturn(1);
            when(updateStatement.executeUpdate())
                    .thenReturn(1);

            var stored =
                    cryptoService.encrypt(
                        new TotpSecretCryptoService.Context(
                            INSTALLATION_ID,
                            AUTHENTICATOR_ID,
                            USER_ID,
                            KEY_VERSION
                        ),
                        testKey,
                        secret
                    );

            storedCiphertext = stored.ciphertext();
            storedNonce = stored.nonce();

            when(authenticatorStatement.executeQuery())
                    .thenReturn(authenticatorResult);
            when(authenticatorResult.next())
                    .thenAnswer(invocation -> authenticatorExists);
            when(authenticatorResult.getString(4))
                    .thenAnswer(invocation -> authenticatorState);
            when(authenticatorResult.getTimestamp(anyInt()))
                    .thenAnswer(invocation -> switch (
                        (int) invocation.getArgument(0)
                    ) {
                        case 5 -> createdAt;
                        case 6 -> expiresAt;
                        case 8 -> Timestamp.from(SERVER_NOW);
                        default -> null;
                    });
            when(authenticatorResult.getInt(3))
                    .thenAnswer(invocation -> {
                        authResultWasNull.set(false);
                        return KEY_VERSION;
                    });
            when(authenticatorResult.getLong(7))
                    .thenAnswer(invocation -> {
                        authResultWasNull.set(true);
                        return 0L;
                    });
            when(authenticatorResult.wasNull())
                    .thenAnswer(invocation -> authResultWasNull.get());
            when(authenticatorResult.getBytes(1))
                    .thenAnswer(invocation -> storedCiphertext.clone());
            when(authenticatorResult.getBytes(2))
                    .thenAnswer(invocation -> storedNonce.clone());

            doAnswer(invocation -> {
                authenticatorState = "ACTIVO";
                return 1;
            }).when(updateStatement).executeUpdate();

        }

        private void stage(byte[] suppliedSecret)
                throws SQLException, java.io.IOException,
                GeneralSecurityException {

            service.stageInitial(
                    connection,
                    INSTALLATION_ID,
                    USER_ID,
                    AUTHENTICATOR_ID,
                    suppliedSecret
            );
        }

        private void confirm(String code)
                throws SQLException, java.io.IOException,
                GeneralSecurityException {

            service.confirmInitial(
                    connection,
                    INSTALLATION_ID,
                    USER_ID,
                    AUTHENTICATOR_ID,
                    code
            );
        }

        private void verifyTransactionOwnership()
                throws SQLException {

            verify(connection, never()).commit();
            verify(connection, never()).rollback();
            verify(connection, never()).close();
            verify(connection, never()).setAutoCommit(anyBoolean());
        }

        private void clear() {

            Arrays.fill(testKey, (byte) 0);
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(storedCiphertext, (byte) 0);
            Arrays.fill(storedNonce, (byte) 0);
            clear(insertedCiphertext.get());
            clear(insertedNonce.get());
            clear(lastLoadedKey.get());
        }

        private static void clear(byte[] value) {

            if (value != null) {

                Arrays.fill(value, (byte) 0);
            }
        }
    }
}
