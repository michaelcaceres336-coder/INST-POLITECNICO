package pe.edu.institutopolitecnico.apppoli.core.service;

import pe.edu.institutopolitecnico.apppoli.core.database.PostgresConnectionService;
import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.vault.ConnectionVaultService;
import pe.edu.institutopolitecnico.apppoli.core.vault.VaultDirectoryGuard;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ConnectionInstallationServiceTests {

    private final PostgresConnectionService postgres =
            mock(PostgresConnectionService.class);

    private final ConnectionVaultService vault =
            mock(ConnectionVaultService.class);

    private final VaultDirectoryGuard guard =
            mock(VaultDirectoryGuard.class);

    private final SetupDatabasePolicy policy =
            new SetupDatabasePolicy(
                    "BD",
                    5432,
                    "politecnica_v2_dev"
            );

    private final ConnectionInstallationService service =
            new ConnectionInstallationService(
                    postgres,
                    vault,
                    guard,
                    policy
            );

    private final PostgresConnectionRequest request =
            new PostgresConnectionRequest(
                    "BD",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "CLAVE_FICTICIA"
            );

    @Test
    void initializeAndRecoverConnection() throws Exception {

        when(postgres.testConnection(request))
                .thenReturn(
                        new PostgresConnectionService.ConnectionResult(
                                request.database(),
                                request.username()
                        )
                );

        AtomicReference<byte[]> stored =
                new AtomicReference<>();

        doAnswer(invocation -> {

            byte[] payload = invocation.getArgument(0);

            stored.set(payload.clone());

            return null;

        }).when(vault).initializeNew(any(byte[].class));

        service.initialize(
                request,
                "politecnica_v2_dev"
        );

        var order = inOrder(guard, postgres, vault);

        order.verify(guard).verify();
        order.verify(postgres).testConnection(request);
        order.verify(vault).initializeNew(any(byte[].class));

        when(vault.load()).thenReturn(stored.get());

        PostgresConnectionRequest recovered =
                service.loadSavedConnection();

        assertEquals(request, recovered);
    }

    @Test
    void rejectFailedConnection() throws Exception {

        when(postgres.testConnection(request))
                .thenThrow(
                        new SQLException(
                                "Conexion fallida",
                                "08001"
                        )
                );

        assertThrows(
                SQLException.class,
                () -> service.initialize(
                        request,
                        request.database()
                )
        );

        verifyNoInteractions(vault);
    }

    @Test
    void rejectIncorrectConfirmation() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.initialize(
                        request,
                        "otra_base"
                )
        );

        verifyNoInteractions(postgres, vault, guard);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "postgres",
            "template0",
            "template1",
            "politecnica_bd"
    })
    void rejectProtectedDatabase(String database) {

        PostgresConnectionRequest protectedRequest =
                new PostgresConnectionRequest(
                        "BD",
                        5432,
                        database,
                        "admin",
                        "CLAVE_FICTICIA"
                );

        assertThrows(
                IllegalArgumentException.class,
                () -> service.initialize(
                        protectedRequest,
                        database
                )
        );

        verifyNoInteractions(postgres, vault, guard);
    }

    @Test
    void rejectInvalidStoredContent() throws Exception {

        byte[] invalid =
                "CONTENIDO_INVALIDO"
                        .getBytes(StandardCharsets.UTF_8);

        when(vault.load()).thenReturn(invalid);

        assertThrows(
                GeneralSecurityException.class,
                service::loadSavedConnection
        );

        assertArrayEquals(
                new byte[invalid.length],
                invalid
        );
    }

    @Test
    void rejectUnsupportedVersion() throws Exception {

        byte[] invalid = """
                {
                    "version": 99,
                    "host": "BD",
                    "port": 5432,
                    "database": "politecnica_v2_dev",
                    "username": "admin",
                    "password": "CLAVE_FICTICIA"
                }
                """.getBytes(StandardCharsets.UTF_8);

        when(vault.load()).thenReturn(invalid);

        assertThrows(
                GeneralSecurityException.class,
                service::loadSavedConnection
        );
    }

    @Test
    void rejectUnauthorizedTarget() {

        var requests = new PostgresConnectionRequest[] {

            new PostgresConnectionRequest(
                    "otro-servidor",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "test"
            ),

            new PostgresConnectionRequest(
                    "BD",
                    5433,
                    "politecnica_v2_dev",
                    "admin",
                    "test"
            ),

            new PostgresConnectionRequest(
                    "BD",
                    5432,
                    "otra_base",
                    "admin",
                    "test"
            )
        };

        for (var invalid : requests) {

            assertThrows(
                    IllegalArgumentException.class,
                    () -> service.testConnection(invalid)
            );

            assertThrows(
                    IllegalArgumentException.class,
                    () -> service.initialize(
                            invalid,
                            invalid.database()
                    )
            );
        }

        verifyNoInteractions(postgres, vault, guard);
    }

    @Test
    void rejectInsecureDirectoryBeforeConnecting()
            throws Exception {

        doThrow(
                new GeneralSecurityException(
                        "Directorio inseguro"
                )
        ).when(guard).verify();

        assertThrows(
                GeneralSecurityException.class,
                () -> service.initialize(
                        request,
                        request.database()
                )
        );

        verifyNoInteractions(postgres, vault);
    }

    @Test
    void rejectInsecureDirectoryBeforeLoading()
            throws Exception {

        doThrow(
                new GeneralSecurityException(
                        "Directorio inseguro"
                )
        ).when(guard).verify();

        assertThrows(
                GeneralSecurityException.class,
                service::loadSavedConnection
        );

        verifyNoInteractions(vault);
    }

    @Test
    void rejectUnconfiguredPolicy() {

        var unconfigured =
                new SetupDatabasePolicy(
                        "",
                        5432,
                        ""
                );

        assertThrows(
                IllegalArgumentException.class,
                () -> unconfigured.verify(request)
        );
    }
}