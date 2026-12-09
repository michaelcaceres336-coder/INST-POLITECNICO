package pe.edu.institutopolitecnico.apppoli.core.database;

import pe.edu.institutopolitecnico.apppoli.core.dto
        .PostgresConnectionRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

@Service
public class PostgresConnectionService {

    private final String sslRootCert;

    public PostgresConnectionService(
            @Value("${app-poli.database.ssl-root-cert:}")
            String sslRootCert) {

        this.sslRootCert = sslRootCert;
    }

    public ConnectionResult testConnection(
            PostgresConnectionRequest request)
            throws SQLException {

        return testConnection(
                request,
                DriverManager::getConnection
        );
    }

    ConnectionResult testConnection(
            PostgresConnectionRequest request,
            ConnectionOpener opener)
            throws SQLException {

        String url = "jdbc:postgresql://"
                + request.host()
                + ":" + request.port()
                + "/" + request.database();

        Properties properties = new Properties();

        properties.setProperty("user", request.username());
        properties.setProperty("password", request.password());

        properties.setProperty("connectTimeout", "5");
        properties.setProperty("loginTimeout", "10");
        properties.setProperty("socketTimeout", "10");
        properties.setProperty("cancelSignalTimeout", "3");

        properties.setProperty("sslmode", "verify-full");
        properties.setProperty("gssEncMode", "disable");

        properties.setProperty(
                "ApplicationName",
                "APP_POLI_V2"
        );

        properties.setProperty(
                "options",
                "-c default_transaction_read_only=on"
        );

        if (sslRootCert != null && !sslRootCert.isBlank()) {

            properties.setProperty(
                    "sslrootcert",
                    sslRootCert
            );
        }

        try (Connection connection =
                     opener.open(url, properties)) {

            connection.setReadOnly(true);

            try (Statement statement =
                         connection.createStatement()) {

                statement.setQueryTimeout(5);

                try (ResultSet result = statement.executeQuery(
                        "SELECT pg_catalog.current_database(), session_user")) {

                    if (!result.next()
                            || !request.database().equals(result.getString(1))
                            || !request.username().equals(result.getString(2))) {

                        throw new SQLException(
                                "Destino PostgreSQL no coincide",
                                "08004"
                        );
                    }

                    return new ConnectionResult(
                            result.getString(1),
                            result.getString(2)
                    );
                }
            }

        } catch (SQLException e) {

            throw new SQLException(
                    "No se pudo verificar la conexion PostgreSQL",
                    e.getSQLState()
            );

        } finally {

            properties.clear();
        }
    }

    @FunctionalInterface
    interface ConnectionOpener {

        Connection open(
                String url,
                Properties properties
        ) throws SQLException;
    }

    public record ConnectionResult(
            String database,
            String username
    ) {
    }
}