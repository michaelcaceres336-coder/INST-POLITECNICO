package pe.edu.institutopolitecnico.apppoli.core.database;

import pe.edu.institutopolitecnico.apppoli.core.dto
        .PostgresConnectionRequest;

import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PostgresConnectionServiceTests {

    private final PostgresConnectionService service =
            new PostgresConnectionService("ca.crt");

    private final PostgresConnectionRequest request =
            new PostgresConnectionRequest(
                    "localhost",
                    5432,
                    "politecnica_v2_dev",
                    "admin",
                    "CLAVE_FICTICIA"
            );

    private Connection mockConnection(String database)
            throws SQLException {

        Connection connection = mock(Connection.class);
        Statement statement = mock(Statement.class);
        ResultSet result = mock(ResultSet.class);

        when(connection.createStatement())
                .thenReturn(statement);

        when(statement.executeQuery(
                "SELECT pg_catalog.current_database(), session_user"))
                .thenReturn(result);

        when(result.next()).thenReturn(true);
        when(result.getString(1)).thenReturn(database);
        when(result.getString(2)).thenReturn("admin");

        return connection;
    }

    @Test
    void verifyConnection() throws Exception {

        Connection connection =
                mockConnection("politecnica_v2_dev");

        var result = service.testConnection(
                request,
                (url, properties) -> {

                    assertEquals(
                            "jdbc:postgresql://localhost:5432/politecnica_v2_dev",
                            url
                    );

                    assertEquals(
                            "verify-full",
                            properties.getProperty("sslmode")
                    );

                    assertEquals(
                            "CLAVE_FICTICIA",
                            properties.getProperty("password")
                    );

                    assertEquals(
                            "ca.crt",
                            properties.getProperty("sslrootcert")
                    );

                    return connection;
                }
        );

        assertEquals("politecnica_v2_dev", result.database());
        assertEquals("admin", result.username());

        verify(connection).setReadOnly(true);
        verify(connection).close();
    }

    @Test
    void rejectInvalidHost() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new PostgresConnectionRequest(
                        "localhost?sslmode=disable",
                        5432,
                        "postgres",
                        "admin",
                        "test"
                )
        );
    }

    @Test
    void rejectInvalidDatabase() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new PostgresConnectionRequest(
                        "localhost",
                        5432,
                        "postgres?sslmode=disable",
                        "admin",
                        "test"
                )
        );
    }

    @Test
    void rejectInvalidPort() {

        assertThrows(
                IllegalArgumentException.class,
                () -> new PostgresConnectionRequest(
                        "localhost",
                        70000,
                        "postgres",
                        "admin",
                        "test"
                )
        );
    }

    @Test
    void hideCredentials() {

        assertFalse(
                request.toString().contains(request.password())
        );

        assertFalse(
                request.toString().contains(request.username())
        );
    }

    @Test
    void sanitizeConnectionError() {

        SQLException error = assertThrows(
                SQLException.class,
                () -> service.testConnection(
                        request,
                        (url, properties) -> {
                            throw new SQLException(
                                    "CLAVE_FICTICIA",
                                    "08001"
                            );
                        }
                )
        );

        assertEquals("08001", error.getSQLState());

        assertFalse(
                error.getMessage().contains("CLAVE_FICTICIA")
        );
    }

    @Test
    void rejectUnexpectedDatabase() throws Exception {

        Connection connection =
                mockConnection("otra_base");

        SQLException error = assertThrows(
                SQLException.class,
                () -> service.testConnection(
                        request,
                        (url, properties) -> connection
                )
        );

        assertEquals("08004", error.getSQLState());

        verify(connection).close();
    }
}