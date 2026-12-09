package pe.edu.institutopolitecnico.apppoli.core.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.mockito.ArgumentCaptor;

import java.nio.file.Files;
import java.nio.file.Path;

import java.security.GeneralSecurityException;

import java.sql.Connection;
import java.sql.Statement;
import java.sql.ResultSet;
import java.sql.SQLTransientConnectionException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PostgresPoolServiceTests {

    @TempDir
    Path directory;

    private Path certificate;

    private final ConnectionInstallationService installation =
            mock(ConnectionInstallationService.class);

    private final InstallationRecoveryRunner recovery =
            mock(InstallationRecoveryRunner.class);

    private final PostgresPoolService.PoolFactory factory =
            mock(PostgresPoolService.PoolFactory.class);

    private final HikariDataSource pool =
            mock(HikariDataSource.class);

    private final Connection connection =
            mock(Connection.class);

    private final Statement statement =
            mock(Statement.class);

    private final ResultSet result =
            mock(ResultSet.class);

    private final SetupDatabasePolicy policy =
            new SetupDatabasePolicy(
                    "BD", 5432, "politecnica_v2_dev"
            );

    private final PostgresConnectionRequest request =
            new PostgresConnectionRequest(
                    "BD",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "CLAVE_FICTICIA"
            );

    @BeforeEach
    void prepareCertificate() throws Exception {

        certificate = Files.createFile(
                directory.resolve("postgresql-server.crt")
        );
    }

    private PostgresPoolService service(boolean enabled) {

        return new PostgresPoolService(
                installation,
                recovery,
                policy,
                enabled,
                certificate.toString(),
                factory
        );
    }

    private void prepareRecovery() throws Exception {

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.CONEXION_VERIFICADA
                );

        when(installation.loadSavedConnection())
                .thenReturn(request);
    }

    private void preparePool() throws Exception {

        when(factory.open(any(HikariConfig.class)))
                .thenReturn(pool);

        when(pool.getConnection())
                .thenReturn(connection);

        when(connection.createStatement())
                .thenReturn(statement);

        when(statement.executeQuery(anyString()))
                .thenReturn(result);

        when(result.next()).thenReturn(true);

        when(result.getString(1))
                .thenReturn(request.database());

        when(result.getString(2))
                .thenReturn(request.username());

        when(result.getString(3))
                .thenReturn("on");
    }

    @Test
    void skipWhenDisabled() {

        var service = service(false);

        service.start();

        assertFalse(service.isStarted());

        verifyNoInteractions(
                recovery, installation, factory
        );
    }

    @Test
    void skipWhenRecoveryNotVerified() {

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.ERROR_CONEXION
                );

        var service = service(true);

        service.start();

        assertFalse(service.isStarted());

        verifyNoInteractions(installation, factory);
    }

    @Test
    void startAndClosePool() throws Exception {

        prepareRecovery();
        preparePool();

        var service = service(true);

        service.start();

        assertTrue(service.isStarted());

        var captor =
                ArgumentCaptor.forClass(HikariConfig.class);

        verify(factory).open(captor.capture());

        HikariConfig config = captor.getValue();

        assertEquals(5, config.getMaximumPoolSize());
        assertEquals(1, config.getMinimumIdle());
        assertTrue(config.isReadOnly());

        assertEquals(
                "verify-full",
                config.getDataSourceProperties()
                        .getProperty("sslmode")
        );

        verify(connection).close();

        // No crear un segundo pool.
        service.start();

        verify(factory, times(1))
                .open(any(HikariConfig.class));

        service.destroy();

        assertFalse(service.isStarted());

        verify(pool).close();

        assertThrows(
                SQLTransientConnectionException.class,
                service::getConnection
        );
    }

    @Test
    void rejectUnexpectedDatabase() throws Exception {

        prepareRecovery();
        preparePool();

        when(result.getString(1))
                .thenReturn("otra_base");

        var service = service(true);

        service.start();

        assertFalse(service.isStarted());

        verify(pool).close();
    }

    @Test
    void rejectUnauthorizedDestination() throws Exception {

        prepareRecovery();

        when(installation.loadSavedConnection())
                .thenReturn(
                        new PostgresConnectionRequest(
                                "otro-servidor",
                                5432,
                                "politecnica_v2_dev",
                                "admin",
                                "CLAVE_FICTICIA"
                        )
                );

        var service = service(true);

        service.start();

        assertFalse(service.isStarted());

        verifyNoInteractions(factory);
    }

    @Test
    void handleVaultFailure() throws Exception {

        prepareRecovery();

        when(installation.loadSavedConnection())
                .thenThrow(
                        new GeneralSecurityException(
                                "Error ficticio"
                        )
                );

        var service = service(true);

        assertDoesNotThrow(service::start);

        assertFalse(service.isStarted());

        verifyNoInteractions(factory);
    }
}