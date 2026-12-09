package pe.edu.institutopolitecnico.apppoli.core.database;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;

import java.sql.SQLException;

import pe.edu.institutopolitecnico.apppoli.core.database
        .PostgresPoolService.PoolStatus;

import pe.edu.institutopolitecnico.apppoli.core.database
        .CoreSchemaService.SchemaStatus;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CoreSchemaServiceTests {

    private final PostgresPoolService pool =
            mock(PostgresPoolService.class);

    private final DataSource dataSource =
            mock(DataSource.class);

    private final CoreSchemaService.SchemaInspector inspector =
            mock(CoreSchemaService.SchemaInspector.class);

    private CoreSchemaService service;

    @BeforeEach
    void prepare() throws Exception {

        service = new CoreSchemaService(
                pool,
                true,
                inspector
        );

        when(pool.getStatus())
                .thenReturn(PoolStatus.DISPONIBLE);

        when(pool.validationDataSource())
                .thenReturn(dataSource);

        when(inspector.inspect(dataSource))
                .thenReturn(
                    SchemaStatus.PENDIENTE_CONFIGURACION
                );
    }

    @Test
    void skipWhenDisabled() {

        var disabled = new CoreSchemaService(
                pool,
                false,
                inspector
        );

        disabled.verify();

        assertEquals(
                SchemaStatus.DESHABILITADA,
                disabled.getStatus()
        );

        verifyNoInteractions(inspector);
    }

    @Test
    void skipWhenDatabaseUnavailable() {

        when(pool.getStatus())
                .thenReturn(
                        PoolStatus.NO_DISPONIBLE
                );

        service.verify();

        assertEquals(
                SchemaStatus.SIN_CONEXION,
                service.getStatus()
        );

        verifyNoInteractions(inspector);
    }

    @Test
    void verifyInstalledSchemaOnlyOnce()
            throws Exception {

        service.verify();
        service.verify();

        assertEquals(
                SchemaStatus.PENDIENTE_CONFIGURACION,
                service.getStatus()
        );

        verify(inspector, times(1))
                .inspect(dataSource);
    }

    @Test
    void verifyAgainAfterConnectionRecovery()
            throws Exception {

        service.verify();

        when(pool.getStatus())
                .thenReturn(
                        PoolStatus.NO_DISPONIBLE
                );

        service.verify();

        assertEquals(
                SchemaStatus.SIN_CONEXION,
                service.getStatus()
        );

        when(pool.getStatus())
                .thenReturn(
                        PoolStatus.DISPONIBLE
                );

        service.verify();

        assertEquals(
                SchemaStatus.PENDIENTE_CONFIGURACION,
                service.getStatus()
        );

        verify(inspector, times(2))
                .inspect(dataSource);
    }

    @Test
    void retryVerificationAfterTemporaryError()
            throws Exception {

        when(inspector.inspect(dataSource))
                .thenThrow(
                        new SQLException(
                            "Error temporal ficticio"
                        )
                )
                .thenReturn(
                        SchemaStatus.PENDIENTE_CONFIGURACION
                );

        service.verify();

        assertEquals(
                SchemaStatus.ERROR_VERIFICACION,
                service.getStatus()
        );

        service.verify();

        assertEquals(
                SchemaStatus.PENDIENTE_CONFIGURACION,
                service.getStatus()
        );
    }

    @Test
    void preserveIncompatibleSchemaStatus()
            throws Exception {

        when(inspector.inspect(dataSource))
                .thenReturn(
                        SchemaStatus.ERROR_ESTRUCTURA
                );

        service.verify();
        service.verify();

        assertEquals(
                SchemaStatus.ERROR_ESTRUCTURA,
                service.getStatus()
        );

        verify(inspector, times(1))
                .inspect(dataSource);
    }
}