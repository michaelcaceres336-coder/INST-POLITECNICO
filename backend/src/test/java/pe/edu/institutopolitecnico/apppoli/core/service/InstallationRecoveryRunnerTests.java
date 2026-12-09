package pe.edu.institutopolitecnico.apppoli.core.service;

import pe.edu.institutopolitecnico.apppoli.core.controller.InstallationController;
import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;

import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class InstallationRecoveryRunnerTests {

    private final InstallationController installation =
            mock(InstallationController.class);

    private final ConnectionInstallationService service =
            mock(ConnectionInstallationService.class);

    private final PostgresConnectionRequest request =
            new PostgresConnectionRequest(
                    "BD",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "CLAVE_FICTICIA"
            );

    private InstallationRecoveryRunner runner(
            boolean enabled) {

        return new InstallationRecoveryRunner(
                installation,
                service,
                enabled
        );
    }

    private void setInstallationStatus(String status) {

        when(installation.status()).thenReturn(
                Map.of(
                        "application", "APP_POLI V2",
                        "installationStatus", status
                )
        );
    }

    private void execute(
            InstallationRecoveryRunner runner) {

        runner.run(new DefaultApplicationArguments());
    }

    @Test
    void skipWhenDisabled() {

        var runner = runner(false);

        execute(runner);

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.DESHABILITADA,
                runner.getRecoveryStatus()
        );

        verifyNoInteractions(installation, service);
    }

    @Test
    void skipUnconfiguredInstallation() {

        setInstallationStatus("SIN_CONFIGURAR");

        var runner = runner(true);

        execute(runner);

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.SIN_CONFIGURAR,
                runner.getRecoveryStatus()
        );

        verifyNoInteractions(service);
    }

    @Test
    void rejectIncompleteInstallation() {

        setInstallationStatus("ERROR_CONFIGURACION");

        var runner = runner(true);

        execute(runner);

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.CONFIGURACION_NO_DISPONIBLE,
                runner.getRecoveryStatus()
        );

        verifyNoInteractions(service);
    }

    @Test
    void recoverAndVerifyConnection() throws Exception {

        setInstallationStatus("PENDIENTE_VALIDACION");

        when(service.loadSavedConnection())
                .thenReturn(request);

        var runner = runner(true);

        execute(runner);

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.CONEXION_VERIFICADA,
                runner.getRecoveryStatus()
        );

        var order = inOrder(service);

        order.verify(service).loadSavedConnection();
        order.verify(service).testConnection(request);

        verifyNoMoreInteractions(service);
    }

    @Test
    void handleVaultFailure() throws Exception {

        setInstallationStatus("PENDIENTE_VALIDACION");

        when(service.loadSavedConnection())
                .thenThrow(
                        new GeneralSecurityException(
                                "Error ficticio"
                        )
                );

        var runner = runner(true);

        assertDoesNotThrow(
                () -> execute(runner)
        );

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.ERROR_BOVEDA,
                runner.getRecoveryStatus()
        );

        verify(service).loadSavedConnection();

        verifyNoMoreInteractions(service);
    }

    @Test
    void handleDatabaseFailure() throws Exception {

        setInstallationStatus("PENDIENTE_VALIDACION");

        when(service.loadSavedConnection())
                .thenReturn(request);

        when(service.testConnection(request))
                .thenThrow(
                        new SQLException(
                                "Conexion no disponible",
                                "08001"
                        )
                );

        var runner = runner(true);

        assertDoesNotThrow(
                () -> execute(runner)
        );

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.ERROR_CONEXION,
                runner.getRecoveryStatus()
        );
    }

    @Test
    void handleUnauthorizedConfiguration() throws Exception {

        setInstallationStatus("PENDIENTE_VALIDACION");

        when(service.loadSavedConnection())
                .thenReturn(request);

        when(service.testConnection(request))
                .thenThrow(
                        new IllegalArgumentException(
                                "Destino no autorizado"
                        )
                );

        var runner = runner(true);

        execute(runner);

        assertEquals(
                InstallationRecoveryRunner
                        .RecoveryStatus.ERROR_CONFIGURACION,
                runner.getRecoveryStatus()
        );
    }
}