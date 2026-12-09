
package pe.edu.institutopolitecnico.apppoli.core.institution;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.context.annotation.Profile;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import pe.edu.institutopolitecnico.apppoli.core.database
        .PostgresPoolService;

import java.sql.SQLException;

import java.util.Map;

@RestController
@Profile("local-dev")
@RequestMapping("/api/core/institution-setup")
class InstitutionSetupController {

    private static final Logger log =
            LoggerFactory.getLogger(
                InstitutionSetupController.class
            );

    private final PostgresPoolService pool;

    InstitutionSetupController(
            PostgresPoolService pool) {

        this.pool = pool;
    }

    // =====================================================
    // 1. VALIDAR DISPONIBILIDAD DEL ASISTENTE
    // =====================================================

    @PostMapping("/authorize")
    ResponseEntity<Map<String, Object>> authorize() {

        try (

            var connection =
                pool.getConnection();

            var statement =
                connection.prepareStatement("""
                    SELECT

                        estado,

                        (
                            pg_catalog.current_database()
                                = 'politecnica_v2_dev'

                            AND pg_catalog.current_setting(
                                'transaction_read_only'
                            ) = 'on'

                            AND uuid_instalacion IS NOT NULL
                        ),

                        (
                            NOT EXISTS (
                                SELECT 1
                                FROM core.tb_institucion
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM personas.tb_persona
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM seguridad.tb_usuario
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM core.tb_administrador_inicial
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM seguridad.tb_credencial_local
                            )
                        )

                    FROM core.tb_instalacion

                    WHERE id = 1
                    """)
        ) {

            statement.setQueryTimeout(5);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    return unavailable();
                }

                String state =
                        result.getString(1);

                boolean validDestination =
                        result.getBoolean(2);

                boolean emptyConfiguration =
                        result.getBoolean(3);

                if (!validDestination) {

                    return unavailable();
                }

                if (!"PENDIENTE_CONFIGURACION"
                        .equals(state)

                        || !emptyConfiguration) {

                    return response(

                        HttpStatus.CONFLICT,

                        false,

                        "CONFIGURACION_NO_DISPONIBLE"
                    );
                }

                return response(

                    HttpStatus.OK,

                    true,

                    "AUTORIZACION_VALIDA"
                );
            }

        } catch (
                SQLException
                | IllegalStateException e) {

            log.warn(
                "INSTITUTION_SETUP_VERIFICACION_FALLIDA: tipo={}",
                e.getClass().getSimpleName()
            );

            return unavailable();
        }
    }

    // =====================================================
    // 2. POSTGRESQL NO DISPONIBLE
    // =====================================================

    private ResponseEntity<Map<String, Object>>
            unavailable() {

        return response(

            HttpStatus.SERVICE_UNAVAILABLE,

            false,

            "CONFIGURACION_NO_VERIFICADA"
        );
    }

    // =====================================================
    // 3. RESPUESTAS SANITIZADAS
    // =====================================================

    private ResponseEntity<Map<String, Object>> response(

            HttpStatus status,

            boolean authorized,

            String code) {

        return ResponseEntity

            .status(status)

            .cacheControl(
                CacheControl.noStore()
            )

            .body(

                Map.<String, Object>of(

                    "authorized",
                    authorized,

                    "code",
                    code
                )
            );
    }
}
