package pe.edu.institutopolitecnico.apppoli.core.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import pe.edu.institutopolitecnico.apppoli.core.dto.PostgresConnectionRequest;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;

@Service
public class PostgresPoolService implements DisposableBean {

    private static final Logger log =
            LoggerFactory.getLogger(PostgresPoolService.class);

    private final ConnectionInstallationService installation;
    private final InstallationRecoveryRunner recovery;
    private final SetupDatabasePolicy policy;

    private final boolean enabled;
    private final String sslRootCert;
    private final PoolFactory factory;

    private volatile HikariDataSource pool;

    private volatile PoolStatus status =
            PoolStatus.NO_INICIADO;

    private boolean ready;
    private boolean stopping;

    @Autowired
    public PostgresPoolService(
            ConnectionInstallationService installation,
            InstallationRecoveryRunner recovery,
            SetupDatabasePolicy policy,

            @Value("${app-poli.pool.enabled:false}")
            boolean enabled,

            @Value("${app-poli.database.ssl-root-cert:}")
            String sslRootCert) {

        this(
                installation,
                recovery,
                policy,
                enabled,
                sslRootCert,
                HikariDataSource::new
        );
    }

    PostgresPoolService(
            ConnectionInstallationService installation,
            InstallationRecoveryRunner recovery,
            SetupDatabasePolicy policy,
            boolean enabled,
            String sslRootCert,
            PoolFactory factory) {

        this.installation = installation;
        this.recovery = recovery;
        this.policy = policy;
        this.enabled = enabled;
        this.sslRootCert = sslRootCert;
        this.factory = factory;
    }

    @EventListener(ApplicationReadyEvent.class)
    public synchronized void start() {

        if (stopping) {
            return;
        }

        ready = true;

        startPool(false);
    }

    private void startPool(boolean retry) {

        if (!enabled) {

            updateStatus(PoolStatus.DESHABILITADO);

            return;
        }

        if (pool != null && !pool.isClosed()) {
            return;
        }

        pool = null;

        RecoveryStatus recovered =
                recovery.getRecoveryStatus();

        boolean authorizedToStart =
                recovered == RecoveryStatus.CONEXION_VERIFICADA
                || (
                    retry &&
                    recovered == RecoveryStatus.ERROR_CONEXION
                );

        if (!authorizedToStart) {

            updateStatus(
                    recovered == RecoveryStatus.ERROR_CONEXION
                        ? PoolStatus.NO_DISPONIBLE
                        : PoolStatus.PENDIENTE_RECUPERACION
            );

            return;
        }

        HikariDataSource candidate = null;

        try {

            PostgresConnectionRequest request =
                    installation.loadSavedConnection();

            policy.verify(request);

            HikariConfig config = createConfig(request);

            candidate = factory.open(config);

            verifyPool(candidate, request);

            pool = candidate;

            candidate = null;

            log.info("POOL_JDBC_INICIADO");

            updateStatus(PoolStatus.DISPONIBLE);

        } catch (Exception e) {

            updateStatus(PoolStatus.NO_DISPONIBLE);

        } finally {

            if (candidate != null) {
                candidate.close();
            }
        }
    }

    @Scheduled(
            fixedDelayString =
                "${app-poli.pool.monitor-delay-ms:15000}",

            initialDelayString =
                "${app-poli.pool.monitor-delay-ms:15000}"
    )
    public synchronized void monitor() {

        if (!ready || stopping || !enabled) {
            return;
        }

        if (pool == null || pool.isClosed()) {

            startPool(true);

            return;
        }

        try (
                var connection = getConnection();
                var statement = connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            try (var result =
                    statement.executeQuery("SELECT 1")) {

                if (!result.next()
                        || result.getInt(1) != 1) {

                    throw new SQLException(
                            "Respuesta PostgreSQL invalida"
                    );
                }
            }

            updateStatus(PoolStatus.DISPONIBLE);

        } catch (SQLException | RuntimeException e) {

            // Mantener el pool existente.
            // HikariCP recuperara las conexiones
            // cuando PostgreSQL vuelva a responder.

            updateStatus(PoolStatus.NO_DISPONIBLE);
        }
    }

    private void updateStatus(PoolStatus next) {

        if (status == next) {
            return;
        }

        status = next;

        if (next == PoolStatus.NO_DISPONIBLE) {

            log.warn("POOL_JDBC_ESTADO: {}", next);

        } else {

            log.info("POOL_JDBC_ESTADO: {}", next);
        }
    }

    private HikariConfig createConfig(
            PostgresConnectionRequest request) {

        if (sslRootCert.isBlank()) {

            throw new IllegalStateException(
                    "Certificado PostgreSQL no configurado"
            );
        }

        Path certificate = Path.of(sslRootCert)
                .toAbsolutePath()
                .normalize();

        if (!Files.isRegularFile(
                certificate, LinkOption.NOFOLLOW_LINKS)) {

            throw new IllegalStateException(
                    "Certificado PostgreSQL no disponible"
            );
        }

        HikariConfig config = new HikariConfig();

        config.setPoolName("APP_POLI_POOL");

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

        config.setMaximumPoolSize(5);
        config.setMinimumIdle(1);

        config.setConnectionTimeout(5000);
        config.setValidationTimeout(2000);

        config.setInitializationFailTimeout(1);

        config.setReadOnly(true);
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
                "socketTimeout", "10"
        );

        config.addDataSourceProperty(
                "cancelSignalTimeout", "3"
        );

        config.addDataSourceProperty(
                "ApplicationName", "APP_POLI_V2_POOL"
        );

        config.addDataSourceProperty(
                "options",
                "-c default_transaction_read_only=on"
        );

        return config;
    }

    private void verifyPool(
            HikariDataSource candidate,
            PostgresConnectionRequest request)
            throws SQLException {

        try (
                var connection = candidate.getConnection();
                var statement = connection.createStatement()
        ) {

            statement.setQueryTimeout(5);

            try (var result = statement.executeQuery("""
                    SELECT
                        pg_catalog.current_database(),
                        session_user,
                        pg_catalog.current_setting(
                            'transaction_read_only'
                        )
                    """)) {

                if (!result.next()

                        || !request.database().equals(
                                result.getString(1))

                        || !request.username().equals(
                                result.getString(2))

                        || !"on".equals(
                                result.getString(3))) {

                    throw new SQLException(
                            "Sesion PostgreSQL no autorizada"
                    );
                }
            }
        }
    }

    public PoolStatus getStatus() {

        return status;
    }

    public boolean isStarted() {

        HikariDataSource current = pool;

        return current != null && !current.isClosed();
    }


    javax.sql.DataSource validationDataSource()
            throws SQLException {

        HikariDataSource current = pool;

        if (current == null || current.isClosed()) {

            throw new SQLTransientConnectionException(
                    "Pool JDBC no disponible"
            );
        }

        return current;
    }


    public Connection getConnection()
            throws SQLException {

        HikariDataSource current = pool;

        if (current == null || current.isClosed()) {

            throw new SQLTransientConnectionException(
                    "Pool JDBC no disponible"
            );
        }

        return current.getConnection();
    }

    @Override
    public synchronized void destroy() {

        stopping = true;
        ready = false;

        HikariDataSource current = pool;

        pool = null;

        if (current != null) {

            current.close();

            log.info("POOL_JDBC_CERRADO");
        }

        updateStatus(PoolStatus.DETENIDO);
    }

    public enum PoolStatus {

        NO_INICIADO,

        DESHABILITADO,

        PENDIENTE_RECUPERACION,

        DISPONIBLE,

        NO_DISPONIBLE,

        DETENIDO
    }

    @FunctionalInterface
    interface PoolFactory {

        HikariDataSource open(HikariConfig config);
    }
}