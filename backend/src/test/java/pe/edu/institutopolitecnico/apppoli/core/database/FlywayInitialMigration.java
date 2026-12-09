package pe.edu.institutopolitecnico.apppoli.core.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import org.flywaydb.core.Flyway;

import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;
import pe.edu.institutopolitecnico.apppoli.core.vault.ConnectionVaultService;
import pe.edu.institutopolitecnico.apppoli.core.vault.VaultCryptoService;
import pe.edu.institutopolitecnico.apppoli.core.vault.VaultDirectoryGuard;
import pe.edu.institutopolitecnico.apppoli.core.vault.WindowsVaultKeyProvider;

import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.LinkOption;

public class FlywayInitialMigration {

    private static final String TARGET =
            "politecnica_v2_dev";

    public static void main(String[] args) {

        if (args.length != 1
                || !("--aplicar=" + TARGET).equals(args[0])) {

            System.err.println(
                    "Confirmacion de destino requerida"
            );

            System.exit(1);
            return;
        }

        Path directory = Path.of(
                System.getProperty("user.home"),
                ".app-poli-v2",
                "dev"
        ).toAbsolutePath().normalize();

        Path certificate =
                directory.resolve("postgresql-server.crt");

        String stage = "RECUPERACION";

        try {

            if (!Files.isRegularFile(
                    certificate,
                    LinkOption.NOFOLLOW_LINKS)) {

                throw new IllegalStateException(
                        "Certificado no disponible"
                );
            }

            var guard = new VaultDirectoryGuard(
                    directory.toString()
            );

            var crypto = new VaultCryptoService();

            var keyProvider = new WindowsVaultKeyProvider(
                    directory.resolve("vault.key.protected")
            );

            var vault = new ConnectionVaultService(
                    crypto,
                    keyProvider,
                    directory.toString()
            );

            var postgres = new PostgresConnectionService(
                    certificate.toString()
            );

            var policy = new SetupDatabasePolicy(
                    "BD", 5432, TARGET
            );

            var installation = new ConnectionInstallationService(
                    postgres,
                    vault,
                    guard,
                    policy
            );

            var request =
                    installation.loadSavedConnection();

            policy.verify(request);

            System.out.println(
                    "1. CREDENCIALES RECUPERADAS"
            );

            stage = "CONEXION";

            HikariConfig config = new HikariConfig();

            config.setPoolName(
                    "APP_POLI_MIGRATION_V1"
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

            config.setReadOnly(false);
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
                    "socketTimeout", "30"
            );

            config.addDataSourceProperty(
                    "ApplicationName",
                    "APP_POLI_MIGRATION_V1"
            );

            try (var pool = new HikariDataSource(config)) {

                stage = "VALIDACION_DESTINO";

                verifyEmptyDatabase(
                        pool,
                        request.username()
                );

                System.out.println(
                        "2. DESTINO NUEVO VERIFICADO"
                );

                stage = "CONFIGURACION_FLYWAY";

                Flyway flyway = Flyway.configure()

                        .dataSource(pool)

                        .locations("classpath:db/migration")

                        .defaultSchema("core")

                        .schemas("core")

                        .createSchemas(true)

                        .cleanDisabled(true)

                        .baselineOnMigrate(false)

                        .validateOnMigrate(true)

                        .outOfOrder(false)

                        .target("1")

                        .load();

                var info = flyway.info();

                var pending = info.pending();

                if (pending.length != 1
                        || info.all().length != 1
                        || !"1".equals(
                            String.valueOf(
                                pending[0].getVersion()
                            )
                        )) {

                    throw new IllegalStateException(
                            "Migraciones inesperadas"
                    );
                }

                System.out.println(
                        "3. MIGRACION V1 IDENTIFICADA"
                );

                stage = "MIGRACION";

                flyway.migrate();

                System.out.println(
                        "4. MIGRACION EJECUTADA"
                );

                stage = "VALIDACION_FINAL";

                flyway.validate();

                verifyInstallation(pool);

                System.out.println(
                        "5. INSTALACION REGISTRADA"
                );

                System.out.println(
                        "6. HISTORIAL FLYWAY VALIDADO"
                );
            }

            System.out.println(
                    "MIGRACION CORE V1 EXITOSA"
            );

        } catch (Exception e) {

            System.err.println(
                    "ERROR EN LA MIGRACION"
            );

            System.err.println(
                    "Etapa: " + stage
            );

            System.err.println(
                    "Tipo: " + e.getClass().getSimpleName()
            );

            System.err.println(
                    "No repetir sin comprobar el destino"
            );

            System.exit(1);
        }
    }

    private static void verifyEmptyDatabase(
            HikariDataSource pool,
            String username)
            throws Exception {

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
                        ) = 'off',

                        NOT pg_catalog.pg_is_in_recovery(),

                        pg_catalog.has_database_privilege(
                            session_user,
                            pg_catalog.current_database(),
                            'CREATE'
                        ),

                        EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_namespace
                            WHERE nspname = 'public'
                        ),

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

                if (!result.next()
                        || !TARGET.equals(result.getString(1))
                        || !username.equals(result.getString(2))) {

                    throw new IllegalStateException(
                            "Base de datos no autorizada"
                    );
                }

                for (int column = 3;
                        column <= 10;
                        column++) {

                    if (!result.getBoolean(column)) {

                        throw new IllegalStateException(
                                "Base incompatible con V1"
                        );
                    }
                }
            }
        }
    }

    private static void verifyInstallation(
            HikariDataSource pool)
            throws Exception {

        try (
                var connection = pool.getConnection();
                var statement = connection.createStatement()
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
                        || result.getObject(2) == null
                        || !"PENDIENTE_CONFIGURACION".equals(
                                result.getString(3))) {

                    throw new IllegalStateException(
                            "Registro de instalacion invalido"
                    );
                }

                System.out.println(
                        "   UUID: " + result.getString(2)
                );

                System.out.println(
                        "   Estado: " + result.getString(3)
                );

                if (result.next()) {

                    throw new IllegalStateException(
                            "Mas de una instalacion"
                    );
                }
            }
        }
    }
}