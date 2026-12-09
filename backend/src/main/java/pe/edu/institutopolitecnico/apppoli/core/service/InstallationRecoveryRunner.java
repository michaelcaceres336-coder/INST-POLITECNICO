package pe.edu.institutopolitecnico.apppoli.core.service;

import pe.edu.institutopolitecnico.apppoli.core.controller.InstallationController;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

@Component
public class InstallationRecoveryRunner
        implements ApplicationRunner {

    private static final Logger log =
            LoggerFactory.getLogger(
                    InstallationRecoveryRunner.class
            );

    private final InstallationController installation;

    private final ConnectionInstallationService service;

    private final boolean enabled;

    private volatile RecoveryStatus recoveryStatus =
            RecoveryStatus.NO_EJECUTADA;

    public InstallationRecoveryRunner(

            InstallationController installation,

            ConnectionInstallationService service,

            @Value("${app-poli.recovery.enabled:false}")
            boolean enabled) {

        this.installation = installation;
        this.service = service;
        this.enabled = enabled;
    }

    @Override
    public void run(ApplicationArguments args) {

        if (!enabled) {

            recoveryStatus =
                    RecoveryStatus.DESHABILITADA;

            return;
        }

        try {

            String installationStatus =
                    installation.status()
                            .get("installationStatus");

            if ("SIN_CONFIGURAR".equals(installationStatus)) {

                recoveryStatus =
                        RecoveryStatus.SIN_CONFIGURAR;

                log.info(
                        "APP_POLI requiere configuracion inicial"
                );

                return;
            }

            if (!"PENDIENTE_VALIDACION".equals(
                    installationStatus)) {

                recoveryStatus =
                        RecoveryStatus.CONFIGURACION_NO_DISPONIBLE;

                log.warn(
                        "Configuracion de instalacion no disponible"
                );

                return;
            }

            var request =
                    service.loadSavedConnection();

            service.testConnection(request);

            recoveryStatus =
                    RecoveryStatus.CONEXION_VERIFICADA;

            log.info(
                    "RECUPERACION_AUTOMATICA_EXITOSA"
            );

        } catch (GeneralSecurityException | IOException e) {

            recoveryStatus =
                    RecoveryStatus.ERROR_BOVEDA;

            log.warn(
                    "No se pudo recuperar la boveda"
            );

        } catch (SQLException e) {

            recoveryStatus =
                    RecoveryStatus.ERROR_CONEXION;

            log.warn(
                    "PostgreSQL no disponible"
            );

        } catch (RuntimeException e) {

            recoveryStatus =
                    RecoveryStatus.ERROR_CONFIGURACION;

            log.warn(
                    "No se pudo validar la configuracion"
            );
        }
    }

    public RecoveryStatus getRecoveryStatus() {

        return recoveryStatus;
    }

    public enum RecoveryStatus {

        NO_EJECUTADA,

        DESHABILITADA,

        SIN_CONFIGURAR,

        CONFIGURACION_NO_DISPONIBLE,

        CONEXION_VERIFICADA,

        ERROR_BOVEDA,

        ERROR_CONEXION,

        ERROR_CONFIGURACION
    }
}