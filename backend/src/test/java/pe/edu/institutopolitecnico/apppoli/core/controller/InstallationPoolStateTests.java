package pe.edu.institutopolitecnico.apppoli.core.controller;

import pe.edu.institutopolitecnico.apppoli.core.database.CoreSchemaService;
import pe.edu.institutopolitecnico.apppoli.core.database.CoreSchemaService.SchemaStatus;
import pe.edu.institutopolitecnico.apppoli.core.database.PostgresPoolService;
import pe.edu.institutopolitecnico.apppoli.core.database.PostgresPoolService.PoolStatus;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class InstallationPoolStateTests {

    private final InstallationController installation =
            mock(InstallationController.class);

    private final InstallationRecoveryRunner recovery =
            mock(InstallationRecoveryRunner.class);

    private final PostgresPoolService pool =
            mock(PostgresPoolService.class);

    private final CoreSchemaService schema =
            mock(CoreSchemaService.class);

    private final InstallationStateController controller =
            new InstallationStateController(
                    installation,
                    recovery,
                    pool,
                    schema
            );

    @BeforeEach
    void prepare() {

        when(schema.getStatus())
                .thenReturn(
                        SchemaStatus.NO_VERIFICADA
                );
    }

    private Map<String, String> readState(
            String installationStatus,
            RecoveryStatus recoveryStatus,
            PoolStatus poolStatus) {

        when(installation.status()).thenReturn(
                Map.of(
                        "application", "APP_POLI V2",
                        "installationStatus",
                        installationStatus
                )
        );

        when(recovery.getRecoveryStatus())
                .thenReturn(recoveryStatus);

        when(pool.getStatus())
                .thenReturn(poolStatus);

        return controller.state();
    }

    @Test
    void reportAvailablePool() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "CONEXION_DISPONIBLE",
                state.get("state")
        );

        assertEquals(
                "DISPONIBLE",
                state.get("poolStatus")
        );

        assertFalse(state.containsKey("password"));
    }

    @Test
    void reportRecoveredPoolAfterStartupFailure() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.ERROR_CONEXION,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "CONEXION_DISPONIBLE",
                state.get("state")
        );
    }

    @Test
    void reportDisconnectedPool() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.NO_DISPONIBLE
        );

        assertEquals(
                "ERROR_CONEXION",
                state.get("state")
        );
    }

    @Test
    void reportPendingPoolStartup() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.NO_INICIADO
        );

        assertEquals(
                "PENDIENTE_VALIDACION",
                state.get("state")
        );
    }

    @Test
    void preserveStartupStatusWhenPoolDisabled() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DESHABILITADO
        );

        assertEquals(
                "CONEXION_VERIFICADA_AL_ARRANQUE",
                state.get("state")
        );
    }

    @Test
    void prioritizeVaultError() {

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.ERROR_BOVEDA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "ERROR_BOVEDA",
                state.get("state")
        );
    }

    @Test
    void prioritizeIncompleteInstallation() {

        var state = readState(
                "ERROR_CONFIGURACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "ERROR_CONFIGURACION",
                state.get("state")
        );
    }

    @Test
    void reportUnconfiguredInstallation() {

        var state = readState(
                "SIN_CONFIGURAR",
                RecoveryStatus.SIN_CONFIGURAR,
                PoolStatus.PENDIENTE_RECUPERACION
        );

        assertEquals(
                "SIN_CONFIGURAR",
                state.get("state")
        );
    }

    @Test
    void reportPendingInstitution() {

        when(schema.getStatus()).thenReturn(
                SchemaStatus.PENDIENTE_CONFIGURACION
        );

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "PENDIENTE_CONFIGURACION",
                state.get("schemaStatus")
        );

        assertEquals(
                "CONEXION_DISPONIBLE",
                state.get("state")
        );
    }

    @Test
    void reportMissingSchema() {

        when(schema.getStatus()).thenReturn(
                SchemaStatus.SIN_ESTRUCTURA
        );

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "SIN_ESTRUCTURA",
                state.get("schemaStatus")
        );
    }

    @Test
    void reportSchemaError() {

        when(schema.getStatus()).thenReturn(
                SchemaStatus.ERROR_ESTRUCTURA
        );

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.DISPONIBLE
        );

        assertEquals(
                "ERROR_ESTRUCTURA",
                state.get("schemaStatus")
        );
    }

    @Test
    void preserveConnectionErrorWithConfiguredSchema() {

        when(schema.getStatus()).thenReturn(
                SchemaStatus.CONFIGURADA
        );

        var state = readState(
                "PENDIENTE_VALIDACION",
                RecoveryStatus.CONEXION_VERIFICADA,
                PoolStatus.NO_DISPONIBLE
        );

        assertEquals(
                "ERROR_CONEXION",
                state.get("state")
        );

        assertEquals(
                "CONFIGURADA",
                state.get("schemaStatus")
        );
    }
}