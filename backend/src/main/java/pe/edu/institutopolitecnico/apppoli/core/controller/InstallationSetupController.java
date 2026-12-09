package pe.edu.institutopolitecnico.apppoli.core.controller;

import pe.edu.institutopolitecnico.apppoli.core.dto
        .PostgresConnectionRequest;

import pe.edu.institutopolitecnico.apppoli.core.service
        .ConnectionInstallationService;

import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;

import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Map;

@RestController
@RequestMapping("/api/core/installation")
public class InstallationSetupController {

    private final ConnectionInstallationService service;
    private final InstallationController installation;

    public InstallationSetupController(
            ConnectionInstallationService service,
            InstallationController installation) {

        this.service = service;
        this.installation = installation;
    }

    @PostMapping(
            value = "/test-connection",
            consumes = "application/json"
    )
    public ResponseEntity<Map<String, String>> testConnection(
            @RequestBody PostgresConnectionRequest request) {

        if (!installationAvailable()) {

            return installationUnavailable();
        }

        try {

            service.testConnection(request);

            return ResponseEntity.ok(
                    Map.of("status", "CONEXION_VERIFICADA")
            );

        } catch (SQLException e) {

            return ResponseEntity.status(422).body(
                    Map.of("status", "CONEXION_FALLIDA")
            );
        }
    }

    @PostMapping(
            value = "/initialize",
            consumes = "application/json"
    )
    public ResponseEntity<Map<String, String>> initialize(
            @RequestBody InitializationRequest request) {

        if (!installationAvailable()) {

            return installationUnavailable();
        }

        if (request == null
                || request.connection() == null
                || request.confirmedDatabase() == null) {

            throw new IllegalArgumentException(
                    "Solicitud de instalacion incompleta"
            );
        }

        try {

            service.initialize(
                    request.connection(),
                    request.confirmedDatabase()
            );

            return ResponseEntity.status(201).body(
                    Map.of("status", "CONFIGURACION_GUARDADA")
            );

        } catch (SQLException e) {

            return ResponseEntity.status(422).body(
                    Map.of("status", "CONEXION_FALLIDA")
            );

        } catch (FileAlreadyExistsException e) {

            return installationUnavailable();

        } catch (IOException | GeneralSecurityException e) {

            return ResponseEntity.status(503).body(
                    Map.of("status", "CONFIGURACION_NO_DISPONIBLE")
            );
        }
    }

    private boolean installationAvailable() {

        return "SIN_CONFIGURAR".equals(
                installation.status().get("installationStatus")
        );
    }

    private ResponseEntity<Map<String, String>>
            installationUnavailable() {

        return ResponseEntity.status(409).body(
                Map.of("status", "INSTALACION_NO_DISPONIBLE")
        );
    }

    @ExceptionHandler({
            IllegalArgumentException.class,
            HttpMessageNotReadableException.class
    })
    public ResponseEntity<Map<String, String>> invalidRequest() {

        return ResponseEntity.badRequest().body(
                Map.of("status", "PARAMETROS_INVALIDOS")
        );
    }

    public record InitializationRequest(
            PostgresConnectionRequest connection,
            String confirmedDatabase
    ) {
    }
}