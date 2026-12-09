package pe.edu.institutopolitecnico.apppoli.core.security;

import pe.edu.institutopolitecnico.apppoli.core.dto
        .PostgresConnectionRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class SetupDatabasePolicy {

    private final String allowedHost;
    private final int allowedPort;
    private final String allowedDatabase;

    public SetupDatabasePolicy(

            @Value("${app-poli.setup.allowed-host:}")
            String allowedHost,

            @Value("${app-poli.setup.allowed-port:5432}")
            int allowedPort,

            @Value("${app-poli.setup.allowed-database:}")
            String allowedDatabase) {

        this.allowedHost = allowedHost;
        this.allowedPort = allowedPort;
        this.allowedDatabase = allowedDatabase;
    }

    public void verify(PostgresConnectionRequest request) {

        if (allowedHost.isBlank()
                || allowedDatabase.isBlank()
                || !allowedHost.equalsIgnoreCase(request.host())
                || allowedPort != request.port()
                || !allowedDatabase.equals(request.database())) {

            throw new IllegalArgumentException(
                    "Destino PostgreSQL no autorizado"
            );
        }
    }
}