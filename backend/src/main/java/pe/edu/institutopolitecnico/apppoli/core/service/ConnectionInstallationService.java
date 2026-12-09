package pe.edu.institutopolitecnico.apppoli.core.service;
import pe.edu.institutopolitecnico.apppoli.core.security.SetupDatabasePolicy;
import pe.edu.institutopolitecnico.apppoli.core.vault.VaultDirectoryGuard;
import pe.edu.institutopolitecnico.apppoli.core.database
        .PostgresConnectionService;

import pe.edu.institutopolitecnico.apppoli.core.dto
        .PostgresConnectionRequest;

import pe.edu.institutopolitecnico.apppoli.core.vault
        .ConnectionVaultService;

import org.springframework.stereotype.Service;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.sql.SQLException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;

@Service
public class ConnectionInstallationService {

    private static final int PAYLOAD_VERSION = 1;

    private static final Set<String> PROTECTED_DATABASES =
            Set.of(
                    "postgres",
                    "template0",
                    "template1",
                    "politecnica_bd"
            );

    private final PostgresConnectionService postgres;
    private final ConnectionVaultService vault;
    private final VaultDirectoryGuard guard;
    private final SetupDatabasePolicy policy;
    private final JsonMapper mapper = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    public ConnectionInstallationService(
            PostgresConnectionService postgres,
            ConnectionVaultService vault,
            VaultDirectoryGuard guard,
            SetupDatabasePolicy policy) {

        this.postgres = postgres;
        this.vault = vault;
        this.guard = guard;
        this.policy = policy;
    }

    public PostgresConnectionService.ConnectionResult testConnection(
            PostgresConnectionRequest request)
            throws SQLException {

        requireAllowedDatabase(request.database());

        policy.verify(request);

        return postgres.testConnection(request);
    }

    public synchronized void initialize(
            PostgresConnectionRequest request,
            String confirmedDatabase)
            throws SQLException, IOException,
                   GeneralSecurityException {

        if (!request.database().equals(confirmedDatabase)) {

            throw new IllegalArgumentException(
                    "La confirmacion de la base de datos no coincide"
            );
        }

    requireAllowedDatabase(request.database());

    policy.verify(request);

    guard.verify();

    // Verificar nuevamente antes de guardar.
    postgres.testConnection(request);

        StoredConnection stored = new StoredConnection(
                PAYLOAD_VERSION,
                request.host(),
                request.port(),
                request.database(),
                request.username(),
                request.password()
        );

        byte[] payload;

        try {

            payload = mapper.writeValueAsBytes(stored);

        } catch (JacksonException e) {

            throw new GeneralSecurityException(
                    "No se pudo preparar la configuracion"
            );
        }

        try {

            vault.initializeNew(payload);

        } finally {

            Arrays.fill(payload, (byte) 0);
        }
    }

    public PostgresConnectionRequest loadSavedConnection()
            throws IOException, GeneralSecurityException {
        guard.verify();
        byte[] payload = vault.load();

        try {

            StoredConnection stored = mapper.readValue(
                    payload,
                    StoredConnection.class
            );

            if (stored == null
                    || stored.version() != PAYLOAD_VERSION) {

                throw new GeneralSecurityException(
                        "Version de configuracion no soportada"
                );
            }

            requireAllowedDatabase(stored.database());

            return new PostgresConnectionRequest(
                    stored.host(),
                    stored.port(),
                    stored.database(),
                    stored.username(),
                    stored.password()
            );

        } catch (JacksonException | IllegalArgumentException e) {

            throw new GeneralSecurityException(
                    "Contenido de configuracion invalido"
            );

        } finally {

            Arrays.fill(payload, (byte) 0);
        }
    }

    private static void requireAllowedDatabase(String database) {

        if (database == null || PROTECTED_DATABASES.contains(
                database.toLowerCase(Locale.ROOT))) {

            throw new IllegalArgumentException(
                    "Base de datos protegida"
            );
        }
    }

    private record StoredConnection(
            int version,
            String host,
            int port,
            String database,
            String username,
            String password
    ) {

        @Override
        public String toString() {

            return "StoredConnection[REDACTED]";
        }
    }
}