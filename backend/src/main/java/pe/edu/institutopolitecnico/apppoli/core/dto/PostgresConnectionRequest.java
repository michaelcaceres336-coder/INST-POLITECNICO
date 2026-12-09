package pe.edu.institutopolitecnico.apppoli.core.dto;

public record PostgresConnectionRequest(

        String host,
        int port,
        String database,
        String username,
        String password

) {

    public PostgresConnectionRequest {

        if (host == null || !host.matches(
                "[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")) {

            throw new IllegalArgumentException(
                    "Servidor PostgreSQL invalido"
            );
        }

        if (port < 1 || port > 65535) {

            throw new IllegalArgumentException(
                    "Puerto PostgreSQL invalido"
            );
        }

        if (!validIdentifier(database)) {

            throw new IllegalArgumentException(
                    "Nombre de base de datos invalido"
            );
        }

        if (!validIdentifier(username)) {

            throw new IllegalArgumentException(
                    "Usuario PostgreSQL invalido"
            );
        }

        if (password == null
                || password.isEmpty()
                || password.length() > 4096
                || password.indexOf('\0') >= 0) {

            throw new IllegalArgumentException(
                    "Contrasena PostgreSQL invalida"
            );
        }
    }

    private static boolean validIdentifier(String value) {

        return value != null
                && value.matches(
                        "[A-Za-z0-9_][A-Za-z0-9_-]{0,62}"
                );
    }

    @Override
    public String toString() {

        return "PostgresConnectionRequest[REDACTED]";
    }
}
