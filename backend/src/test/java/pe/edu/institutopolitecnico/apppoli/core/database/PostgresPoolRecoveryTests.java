package pe.edu.institutopolitecnico.apppoli.core.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;
import pe.edu.institutopolitecnico.apppoli.core.database.PostgresPoolService.PoolStatus;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.sql.ResultSet;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PostgresPoolRecoveryTests {

    @TempDir
    Path directory;

    private PostgresPoolService service;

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

    private final PostgresConnectionRequest request =
            new PostgresConnectionRequest(
                    "BD",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "CLAVE_FICTICIA"
            );

    @BeforeEach
    void prepare() throws Exception {

        Path certificate = Files.createFile(
                directory.resolve("postgresql-server.crt")
        );

        var policy = new SetupDatabasePolicy(
                "BD", 5432, "politecnica_v2_dev"
        );

        service = new PostgresPoolService(
                installation,
                recovery,
                policy,
                true,
                certificate.toString(),
                factory
        );

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.CONEXION_VERIFICADA
                );

        when(installation.loadSavedConnection())
                .thenReturn(request);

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

        when(result.getInt(1)).thenReturn(1);
    }

    @Test
    void skipMonitoringBeforeStartup() {

        service.monitor();

        assertEquals(
                PoolStatus.NO_INICIADO,
                service.getStatus()
        );

        verifyNoInteractions(factory);
    }

    @Test
    void recoverWhenDatabaseWasUnavailableAtStartup() {

        when(recovery.getRecoveryStatus())
                .thenReturn(RecoveryStatus.ERROR_CONEXION);

        service.start();

        assertEquals(
                PoolStatus.NO_DISPONIBLE,
                service.getStatus()
        );

        assertFalse(service.isStarted());

        service.monitor();

        assertTrue(service.isStarted());

        assertEquals(
                PoolStatus.DISPONIBLE,
                service.getStatus()
        );
    }

    @Test
    void retryFailedPoolCreation() {

        when(factory.open(any(HikariConfig.class)))
                .thenThrow(
                        new IllegalStateException(
                                "Servidor no disponible"
                        )
                )
                .thenReturn(pool);

        service.start();

        assertFalse(service.isStarted());

        service.monitor();

        assertTrue(service.isStarted());

        assertEquals(
                PoolStatus.DISPONIBLE,
                service.getStatus()
        );

        verify(factory, times(2))
                .open(any(HikariConfig.class));
    }

    @Test
    void detectFailureAndRecoverExistingPool()
            throws Exception {

        service.start();

        assertEquals(
                PoolStatus.DISPONIBLE,
                service.getStatus()
        );

        when(pool.getConnection())
                .thenThrow(
                        new SQLException(
                                "Conexion interrumpida",
                                "08006"
                        )
                )
                .thenReturn(connection);

        service.monitor();

        assertEquals(
                PoolStatus.NO_DISPONIBLE,
                service.getStatus()
        );

        service.monitor();

        assertEquals(
                PoolStatus.DISPONIBLE,
                service.getStatus()
        );

        verify(factory, times(1))
                .open(any(HikariConfig.class));

        verify(pool, never()).close();
    }

    @Test
    void doNotBypassVaultFailure() {

        when(recovery.getRecoveryStatus())
                .thenReturn(RecoveryStatus.ERROR_BOVEDA);

        service.start();
        service.monitor();

        assertEquals(
                PoolStatus.PENDIENTE_RECUPERACION,
                service.getStatus()
        );

        verifyNoInteractions(installation, factory);
    }

    @Test
    void stopMonitoringAfterShutdown() {

        service.start();
        service.destroy();

        service.monitor();

        assertEquals(
                PoolStatus.DETENIDO,
                service.getStatus()
        );

        assertFalse(service.isStarted());

        verify(factory, times(1))
                .open(any(HikariConfig.class));

        verify(pool, times(1)).close();
    }
}