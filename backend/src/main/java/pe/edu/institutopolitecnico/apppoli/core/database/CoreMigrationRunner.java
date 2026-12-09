package pe.edu.institutopolitecnico.apppoli.core.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.CoreMigrationType;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;

import pe.edu.institutopolitecnico.apppoli.core.database
        .CoreSchemaService.SchemaStatus;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;

import java.sql.SQLException;

import java.util.TreeMap;
import java.util.UUID;

@Component
@Profile("local-dev")
@ConditionalOnProperty(
        name = "app-poli.migration.enabled",
        havingValue = "true"
)
public class CoreMigrationRunner
        implements ApplicationRunner {

    private static final Logger log =
            LoggerFactory.getLogger(
                    CoreMigrationRunner.class
            );

    private static final String TARGET =
            "politecnica_v2_dev";

    private final ConnectionInstallationService installation;
    private final SetupDatabasePolicy policy;
    private final Environment environment;
    private final String sslRootCert;

    public CoreMigrationRunner(
            ConnectionInstallationService installation,
            SetupDatabasePolicy policy,
            Environment environment,

            @Value("${app-poli.database.ssl-root-cert:}")
            String sslRootCert) {

        this.installation = installation;
        this.policy = policy;
        this.environment = environment;
        this.sslRootCert = sslRootCert;
    }

    @Override
    public void run(ApplicationArguments args) {

        String stage = "AUTORIZACION";

        try {

            requireMaintenanceMode();

            if (!"true".equals(
                    option(args,
                        "app-poli.migration.enabled"))) {

                throw new IllegalArgumentException(
                        "Migracion no autorizada"
                );
            }

            String database = option(
                    args,
                    "app-poli.migration.confirm-database"
            );

            String version = option(
                    args,
                    "app-poli.migration.target"
            );

            String identity = option(
                    args,
                    "app-poli.migration.confirm-installation"
            );

            int target = validateApproval(
                    database, version, identity
            );

            stage = "RECUPERACION";

            var request =
                    installation.loadSavedConnection();

            policy.verify(request);

            if (!TARGET.equals(request.database())) {

                throw new IllegalStateException(
                        "Destino no autorizado"
                );
            }

            stage = "VALIDACION_PREVIA";

            try (var reader = openPool(request, true)) {

                verifyDestination(
                        reader, request, true
                );

                SchemaStatus status =
                        CoreSchemaService.inspectSchema(
                                reader
                        );

                boolean fresh =
                        status == SchemaStatus.SIN_ESTRUCTURA;

                if (!fresh
                        && status != SchemaStatus.PENDIENTE_CONFIGURACION
                        && status != SchemaStatus.PENDIENTE_MIGRACION
                        && status != SchemaStatus.CONFIGURADA) {

                    throw new IllegalStateException(
                            "Estructura no autorizada"
                    );
                }

                verifyIdentity(reader, identity, fresh);

                Flyway inspection = configure(reader);

                MigrationInfo[] plan = inspection.info().all();

                log.info(
                        "CORE_MIGRACION_VERSION_OBJETIVO: {}",
                        target
                );

                log.info(
                        "CORE_MIGRACION_TOTAL_ENTRADAS: {}",
                        plan.length
                );

                for (MigrationInfo entry : plan) {

                    log.info(
                            "CORE_MIGRACION_PLAN: version={}, tipo={}, estado={}",
                            entry.getVersion(),
                            entry.getType(),
                            entry.getState()
                    );
                }

                int pending;

                try {

                    pending = validatePlan(plan, target);

                } catch (IllegalStateException e) {

                    log.error(
                            "CORE_PLAN_RECHAZADO: {}",
                            e.getMessage()
                    );

                    throw e;
                }

                if (args.containsOption(
                        "app-poli.migration.inspect-only")) {

                    log.info(
                            "CORE_INSPECCION_EXITOSA: pendientes={}",
                            pending
                    );

                    log.info(
                            "NINGUNA_MIGRACION_EJECUTADA"
                    );

                    return;
                }





                log.info(
                        "MIGRACIONES_PENDIENTES: {}",
                        pending
                );

                if (pending == 0) {

                    inspection.validate();

                    log.info(
                        "CORE_MIGRACION_SIN_CAMBIOS"
                    );

                    return;
                }

                stage = "MIGRACION_AUTORIZADA";

                try (var writer = openPool(request, false)) {

                    verifyDestination(
                            writer, request, false
                    );

                    verifyIdentity(
                            writer, identity, fresh
                    );

                    Flyway migration = configure(writer);

                    if (validatePlan(
                            migration.info().all(),
                            target) != pending) {

                        throw new IllegalStateException(
                                "Plan de migracion modificado"
                        );
                    }

                    migration.migrate();

                    migration.validate();

                    if (validatePlan(
                            migration.info().all(),
                            target) != 0) {

                        throw new IllegalStateException(
                                "Migraciones pendientes"
                        );
                    }
                }

                stage = "VALIDACION_FINAL";

                SchemaStatus finalStatus =
                        CoreSchemaService.inspectSchema(
                                reader
                        );

                if (finalStatus
                            != SchemaStatus.PENDIENTE_CONFIGURACION

                        && finalStatus
                            != SchemaStatus.CONFIGURADA) {

                    throw new IllegalStateException(
                            "Estructura final no valida"
                    );
                }

                if (!fresh) {

                    verifyIdentity(
                            reader, identity, false
                    );
                }

                log.info(
                        "CORE_MIGRACION_EXITOSA: V{}",
                        target
                );
            }

        } catch (Exception e) {

            log.error(
                    "CORE_MIGRACION_FALLIDA: etapa={}, tipo={}",
                    stage,
                    e.getClass().getSimpleName()
            );

            throw new IllegalStateException(
                    "Migracion detenida. Revisar el estado de la BD"
            );
        }
    }

    private void requireMaintenanceMode() {

        String[] disabledProperties = {

            "app-poli.setup.enabled",
            "app-poli.pool.enabled",
            "app-poli.recovery.enabled",
            "app-poli.schema.enabled"
        };

        for (String property : disabledProperties) {

            if (environment.getProperty(
                    property,
                    Boolean.class,
                    false)) {

                throw new IllegalStateException(
                        "Modo mantenimiento requerido"
                );
            }
        }

        if (!"127.0.0.1".equals(
                    environment.getProperty("server.address"))

                || !"0".equals(
                    environment.getProperty("server.port"))) {

            throw new IllegalStateException(
                    "Servidor de mantenimiento no autorizado"
            );
        }
    }

    private static String option(
            ApplicationArguments args,
            String name) {

        var values = args.getOptionValues(name);

        if (values == null
                || values.size() != 1
                || values.getFirst().isBlank()) {

            throw new IllegalArgumentException(
                    "Confirmacion requerida"
            );
        }

        return values.getFirst();
    }

    static int validateApproval(
            String database,
            String version,
            String identity) {

        if (!TARGET.equals(database)) {

            throw new IllegalArgumentException(
                    "Base no autorizada"
            );
        }

        if (!version.matches("[1-9][0-9]{0,8}")) {

            throw new IllegalArgumentException(
                    "Version no valida"
            );
        }

        if (!"NUEVA".equals(identity)
                && !UUID.fromString(identity)
                        .toString().equals(identity)) {

            throw new IllegalArgumentException(
                    "Identidad no valida"
            );
        }

        return Integer.parseInt(version);
    }

    static int validatePlan(
            MigrationInfo[] migrations,
            int target) {

        var versions =
                new TreeMap<Integer, MigrationState>();

        for (MigrationInfo migration : migrations) {

            if (CoreMigrationType.SCHEMA.equals(
                    migration.getType())

                    && migration.getState()
                        == MigrationState.SUCCESS) {

                continue;
            }

            if (!CoreMigrationType.SQL.equals(
                        migration.getType())

                    || migration.getVersion() == null) {

                throw new IllegalStateException(
                        "Migracion no autorizada"
                );
            }

            var state = migration.getState();

            if (state != MigrationState.SUCCESS
                    && state != MigrationState.PENDING) {

                throw new IllegalStateException(
                        "Historial incompatible"
                );
            }

            int version = Integer.parseInt(
                    migration.getVersion().toString()
            );

            if (versions.put(version, state) != null) {

                throw new IllegalStateException(
                        "Version duplicada"
                );
            }
        }

        if (versions.isEmpty()
                || versions.lastKey() != target) {

            throw new IllegalStateException(
                    "Version objetivo incorrecta"
            );
        }

        int expected = 1;
        int pending = 0;

        for (var entry : versions.entrySet()) {

            if (entry.getKey() != expected++) {

                throw new IllegalStateException(
                        "Secuencia de versiones incompleta"
                );
            }

            if (entry.getValue()
                    == MigrationState.PENDING) {

                pending++;

            } else if (pending > 0) {

                throw new IllegalStateException(
                        "Historial fuera de orden"
                );
            }
        }

        return pending;
    }

    private Flyway configure(HikariDataSource pool) {

        return Flyway.configure()

                .dataSource(pool)

                .locations("classpath:db/migration")

                .defaultSchema("core")

                .schemas("core")

                .createSchemas(true)

                .cleanDisabled(true)

                .baselineOnMigrate(false)

                .validateOnMigrate(true)

                .outOfOrder(false)

                .ignoreMigrationPatterns(
                        "versioned:pending"
                )

                .load();
    }

    private HikariDataSource openPool(
            PostgresConnectionRequest request,
            boolean readOnly) {

        if (sslRootCert.isBlank()) {

            throw new IllegalStateException(
                    "Certificado no configurado"
            );
        }

        Path certificate = Path.of(sslRootCert)
                .toAbsolutePath()
                .normalize();

        if (!Files.isRegularFile(
                certificate,
                LinkOption.NOFOLLOW_LINKS)) {

            throw new IllegalStateException(
                    "Certificado no disponible"
            );
        }

        HikariConfig config = new HikariConfig();

        config.setPoolName(
                readOnly
                    ? "APP_POLI_MIGRATION_READ"
                    : "APP_POLI_MIGRATION_WRITE"
        );

        config.setJdbcUrl(
                "jdbc:postgresql://"
                        + request.host()
                        + ":"
                        + request.port()
                        + "/"
                        + request.database()
        );

        config.setUsername(request.username());
        config.setPassword(request.password());

        config.setMaximumPoolSize(3);
        config.setMinimumIdle(0);

        config.setConnectionTimeout(5000);
        config.setValidationTimeout(2000);

        config.setReadOnly(readOnly);
        config.setAutoCommit(true);
        config.setRegisterMbeans(false);

        config.addDataSourceProperty(
                "sslmode", "verify-full"
        );

        config.addDataSourceProperty(
                "sslrootcert", certificate.toString()
        );

        config.addDataSourceProperty(
                "gssEncMode", "disable"
        );

        config.addDataSourceProperty(
                "connectTimeout", "5"
        );

        config.addDataSourceProperty(
                "loginTimeout", "10"
        );

        config.addDataSourceProperty(
                "socketTimeout", "60"
        );

        config.addDataSourceProperty(
                "ApplicationName",
                config.getPoolName()
        );

        config.addDataSourceProperty(
                "options",

                readOnly
                    ? "-c default_transaction_read_only=on"
                    : "-c default_transaction_read_only=off"
        );

        return new HikariDataSource(config);
    }

    private void verifyDestination(
            HikariDataSource pool,
            PostgresConnectionRequest request,
            boolean readOnly)
            throws SQLException {

        try (
                var connection = pool.getConnection();
                var statement = connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            try (var result = statement.executeQuery("""
                    SELECT
                        pg_catalog.current_database(),
                        session_user,
                        pg_catalog.current_setting(
                            'transaction_read_only'
                        ),
                        pg_catalog.pg_is_in_recovery()
                    """)) {

                if (!result.next()

                        || !TARGET.equals(
                                result.getString(1))

                        || !request.username().equals(
                                result.getString(2))

                        || !(readOnly ? "on" : "off")
                                .equals(result.getString(3))

                        || result.getBoolean(4)) {

                    throw new SQLException(
                            "Destino incompatible"
                    );
                }
            }
        }
    }

    private void verifyIdentity(
            HikariDataSource pool,
            String identity,
            boolean fresh)
            throws SQLException {

        try (
                var connection = pool.getConnection();
                var statement = connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            if (fresh) {

                if (!"NUEVA".equals(identity)) {

                    throw new SQLException(
                            "Inicializacion no confirmada"
                    );
                }

                try (var result = statement.executeQuery("""
                        SELECT pg_catalog.to_regnamespace(
                            'core'
                        ) IS NULL
                        """)) {

                    if (!result.next()
                            || !result.getBoolean(1)) {

                        throw new SQLException(
                                "La base ya contiene CORE"
                        );
                    }
                }

                return;
            }

            try (var result = statement.executeQuery("""
                    SELECT uuid_instalacion
                    FROM core.tb_instalacion
                    WHERE id = 1
                    """)) {

                if (!result.next()

                        || !identity.equals(
                                result.getString(1))

                        || result.next()) {

                    throw new SQLException(
                            "Identidad de instalacion incorrecta"
                    );
                }
            }
        }
    }
}