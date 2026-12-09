package pe.edu.institutopolitecnico.apppoli.core.database;

import org.flywaydb.core.Flyway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;

import java.sql.SQLException;
import java.util.Arrays;

import pe.edu.institutopolitecnico.apppoli.core.database
        .PostgresPoolService.PoolStatus;

@Service
public class CoreSchemaService {

    private static final Logger log =
            LoggerFactory.getLogger(CoreSchemaService.class);

    private final PostgresPoolService pool;
    private final boolean enabled;
    private final SchemaInspector inspector;

    private volatile SchemaStatus status =
            SchemaStatus.NO_VERIFICADA;

    @Autowired
    public CoreSchemaService(
            PostgresPoolService pool,

            @Value("${app-poli.schema.enabled:false}")
            boolean enabled) {

        this(
                pool,
                enabled,
                CoreSchemaService::inspectSchema
        );
    }

    CoreSchemaService(
            PostgresPoolService pool,
            boolean enabled,
            SchemaInspector inspector) {

        this.pool = pool;
        this.enabled = enabled;
        this.inspector = inspector;
    }

    @Scheduled(
            initialDelayString =
                "${app-poli.schema.initial-delay-ms:1000}",

            fixedDelayString =
                "${app-poli.schema.check-delay-ms:30000}"
    )
    public synchronized void verify() {

        if (!enabled) {

            updateStatus(
                    SchemaStatus.DESHABILITADA
            );

            return;
        }

        if (pool.getStatus() != PoolStatus.DISPONIBLE) {

            updateStatus(
                    SchemaStatus.SIN_CONEXION
            );

            return;
        }

        // No repetir la validacion si ya conocemos
        // el estado de la estructura.
        if (status != SchemaStatus.NO_VERIFICADA
                && status != SchemaStatus.SIN_CONEXION
                && status != SchemaStatus.ERROR_VERIFICACION) {

            return;
        }

        try {

            SchemaStatus detected =
                    inspector.inspect(
                            pool.validationDataSource()
                    );

            updateStatus(detected);

        } catch (SQLException | RuntimeException e) {

            updateStatus(
                    SchemaStatus.ERROR_VERIFICACION
            );
        }
    }

    static SchemaStatus inspectSchema(
            DataSource dataSource)
            throws SQLException {

        try (
                var connection =
                        dataSource.getConnection();

                var statement =
                        connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            try (var result = statement.executeQuery("""
                    SELECT

                        pg_catalog.current_setting(
                            'transaction_read_only'
                        ) = 'on',

                        pg_catalog.to_regnamespace(
                            'core'
                        ) IS NOT NULL,

                        pg_catalog.to_regclass(
                            'core.flyway_schema_history'
                        ) IS NOT NULL,

                        pg_catalog.to_regclass(
                            'core.tb_instalacion'
                        ) IS NOT NULL,

                        NOT EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_namespace
                            WHERE LEFT(nspname, 3) <> 'pg_'
                              AND nspname NOT IN (
                                  'public',
                                  'information_schema'
                              )
                        ),

                        NOT EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_depend d
                            JOIN pg_catalog.pg_namespace n
                                ON n.oid = d.refobjid
                            WHERE d.refclassid =
                                'pg_catalog.pg_namespace'
                                ::pg_catalog.regclass
                              AND n.nspname = 'public'
                        ),

                        NOT EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_extension
                            WHERE extname <> 'plpgsql'
                        ),

                        NOT EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_event_trigger
                        )
                    """)) {

                if (!result.next()) {

                    return SchemaStatus.ERROR_ESTRUCTURA;
                }

                if (!result.getBoolean(1)) {

                    return SchemaStatus.ERROR_ESTRUCTURA;
                }

                boolean coreExists =
                        result.getBoolean(2);

                boolean historyExists =
                        result.getBoolean(3);

                boolean installationExists =
                        result.getBoolean(4);

                boolean emptyDatabase =
                        result.getBoolean(5)
                        && result.getBoolean(6)
                        && result.getBoolean(7)
                        && result.getBoolean(8);

                if (!coreExists) {

                    return emptyDatabase
                            ? SchemaStatus.SIN_ESTRUCTURA
                            : SchemaStatus.ERROR_ESTRUCTURA;
                }

                if (!historyExists || !installationExists) {

                    return SchemaStatus.ERROR_ESTRUCTURA;
                }
            }
        }

        Flyway flyway = Flyway.configure()

                .dataSource(dataSource)

                .locations("classpath:db/migration")

                .defaultSchema("core")

                .schemas("core")

                .createSchemas(false)

                .cleanDisabled(true)

                .baselineOnMigrate(false)

                .outOfOrder(false)

                .ignoreMigrationPatterns(
                        "versioned:pending"
                )

                .load();

        var validation =
                flyway.validateWithResult();

        if (!validation.validationSuccessful) {

            return SchemaStatus.ERROR_ESTRUCTURA;
        }

        var info = flyway.info();

        boolean versionOneApplied =
                Arrays.stream(info.all())
                        .anyMatch(migration ->
                                migration.getVersion() != null
                                && "1".equals(
                                    migration.getVersion()
                                            .toString()
                                )
                                && "SUCCESS".equals(
                                    migration.getState()
                                            .name()
                                )
                        );

        if (!versionOneApplied) {

            return SchemaStatus.ERROR_ESTRUCTURA;
        }

        SchemaStatus installationStatus;

        try (
                var connection =
                        dataSource.getConnection();

                var statement =
                        connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            try (var result = statement.executeQuery("""
                    SELECT
                        id,
                        uuid_instalacion,
                        estado
                    FROM core.tb_instalacion
                    """)) {

                if (!result.next()
                        || result.getInt(1) != 1
                        || result.getObject(2) == null) {

                    return SchemaStatus.ERROR_ESTRUCTURA;
                }

                String installationState =
                        result.getString(3);

                installationStatus =
                        switch (installationState) {

                            case "PENDIENTE_CONFIGURACION" ->
                                SchemaStatus.PENDIENTE_CONFIGURACION;

                            case "OPERATIVO" ->
                                SchemaStatus.CONFIGURADA;

                            default ->
                                SchemaStatus.ERROR_ESTRUCTURA;
                        };

                if (result.next()) {

                    return SchemaStatus.ERROR_ESTRUCTURA;
                }
            }
        }

        if (installationStatus
                == SchemaStatus.ERROR_ESTRUCTURA) {

            return installationStatus;
        }

        if (info.pending().length > 0) {

            return SchemaStatus.PENDIENTE_MIGRACION;
        }

        return installationStatus;
    }

    private void updateStatus(SchemaStatus next) {

        if (status == next) {
            return;
        }

        status = next;

        if (next == SchemaStatus.ERROR_ESTRUCTURA
                || next == SchemaStatus.ERROR_VERIFICACION) {

            log.warn("CORE_SCHEMA_ESTADO: {}", next);

        } else {

            log.info("CORE_SCHEMA_ESTADO: {}", next);
        }
    }

    public SchemaStatus getStatus() {

        return status;
    }

    public enum SchemaStatus {

        NO_VERIFICADA,

        DESHABILITADA,

        SIN_CONEXION,

        SIN_ESTRUCTURA,

        PENDIENTE_MIGRACION,

        PENDIENTE_CONFIGURACION,

        CONFIGURADA,

        ERROR_ESTRUCTURA,

        ERROR_VERIFICACION
    }

    @FunctionalInterface
    interface SchemaInspector {

        SchemaStatus inspect(DataSource dataSource)
                throws SQLException;
    }
}