package pe.edu.institutopolitecnico.apppoli.core.controller;

import pe.edu.institutopolitecnico.apppoli.core.database.CoreSchemaService;
import pe.edu.institutopolitecnico.apppoli.core.database.PostgresPoolService;
import pe.edu.institutopolitecnico.apppoli.core.database.PostgresPoolService.PoolStatus;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/core/installation")
public class InstallationStateController {

    private final InstallationController installation;
    private final InstallationRecoveryRunner recovery;
    private final PostgresPoolService pool;
    private final CoreSchemaService schema;

    public InstallationStateController(
            InstallationController installation,
            InstallationRecoveryRunner recovery,
            PostgresPoolService pool,
            CoreSchemaService schema) {

        this.installation = installation;
        this.recovery = recovery;
        this.pool = pool;
        this.schema = schema;
    }

    @GetMapping("/state")
    public Map<String, String> state() {

        String installationStatus =
                installation.status()
                        .get("installationStatus");

        RecoveryStatus recoveryStatus =
                recovery.getRecoveryStatus();

        PoolStatus poolStatus =
                pool.getStatus();

        String state = resolveState(
                installationStatus,
                recoveryStatus,
                poolStatus
        );

        return Map.of(
                "application", "APP_POLI V2",
                "installationStatus", installationStatus,
                "recoveryStatus", recoveryStatus.name(),
                "poolStatus", poolStatus.name(),
                "schemaStatus", schema.getStatus().name(),
                "state", state
        );
    }

    private String resolveState(
            String installationStatus,
            RecoveryStatus recoveryStatus,
            PoolStatus poolStatus) {

        return switch (installationStatus) {

            case "SIN_CONFIGURAR" ->
                    "SIN_CONFIGURAR";

            case "BOVEDA_BLOQUEADA" ->
                    "BOVEDA_BLOQUEADA";

            case "PENDIENTE_VALIDACION" ->
                    resolveConnection(
                            recoveryStatus,
                            poolStatus
                    );

            default ->
                    "ERROR_CONFIGURACION";
        };
    }

    private String resolveConnection(
            RecoveryStatus recoveryStatus,
            PoolStatus poolStatus) {

        if (recoveryStatus == RecoveryStatus.ERROR_BOVEDA) {
            return "ERROR_BOVEDA";
        }

        if (recoveryStatus == RecoveryStatus.ERROR_CONFIGURACION) {
            return "ERROR_CONFIGURACION";
        }

        boolean validRecovery =
                recoveryStatus == RecoveryStatus.CONEXION_VERIFICADA
                || recoveryStatus == RecoveryStatus.ERROR_CONEXION;

        if (validRecovery) {

            if (poolStatus == PoolStatus.DISPONIBLE) {
                return "CONEXION_DISPONIBLE";
            }

            if (poolStatus == PoolStatus.NO_DISPONIBLE) {
                return "ERROR_CONEXION";
            }
        }

        if (recoveryStatus == RecoveryStatus.ERROR_CONEXION) {
            return "ERROR_CONEXION";
        }

        if (recoveryStatus == RecoveryStatus.CONEXION_VERIFICADA
                && poolStatus == PoolStatus.DESHABILITADO) {

            return "CONEXION_VERIFICADA_AL_ARRANQUE";
        }

        return "PENDIENTE_VALIDACION";
    }
}