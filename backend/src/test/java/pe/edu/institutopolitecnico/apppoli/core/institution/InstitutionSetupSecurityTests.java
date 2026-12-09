
package pe.edu.institutopolitecnico.apppoli.core.institution;

import jakarta.servlet.Filter;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;

import org.springframework.boot.test.context.SpringBootTest;

import org.springframework.http.HttpHeaders;

import org.springframework.test.context.ActiveProfiles;

import org.springframework.test.context.bean.override.mockito
        .MockitoBean;

import org.springframework.test.web.servlet.MockMvc;

import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import org.springframework.web.context.WebApplicationContext;

import pe.edu.institutopolitecnico.apppoli.core.database
        .PostgresPoolService;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import static org.springframework.test.web.servlet.request
        .MockMvcRequestBuilders.*;

import static org.springframework.test.web.servlet.result
        .MockMvcResultMatchers.*;

@SpringBootTest(

    webEnvironment =
        SpringBootTest.WebEnvironment.MOCK,

    properties = {

        "app-poli.setup.enabled=false",

        "app-poli.recovery.enabled=false",

        "app-poli.pool.enabled=false",

        "app-poli.schema.enabled=false",

        "app-poli.migration.enabled=false",

        "APP_POLI_INSTITUTION_SETUP_ENABLED=false"
    }
)
@ActiveProfiles("local-dev")
class InstitutionSetupSecurityTests {

    private static final String BASE =
            "/api/core/institution-setup";

    private static final String AUTHORIZE =
            BASE + "/authorize";

    private static final String VALID_TOKEN =
            "Bearer " + "ab".repeat(32);

    private static final String INVALID_TOKEN =
            "Bearer " + "ac".repeat(32);

    @Autowired
    private WebApplicationContext context;

    @Autowired
    @Qualifier("springSecurityFilterChain")
    private Filter securityFilter;

    @MockitoBean
    private InstitutionSetupAuthorization authorization;

    @MockitoBean
    private PostgresPoolService pool;

    private final Connection connection =
            mock(Connection.class);

    private final PreparedStatement statement =
            mock(PreparedStatement.class);

    private final ResultSet result =
            mock(ResultSet.class);

    private MockMvc mvc;

    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void prepare() throws Exception {

        mvc = MockMvcBuilders

            .webAppContextSetup(context)

            .addFilters(securityFilter)

            .build();

        when(authorization.isValidCredential(
                VALID_TOKEN))
                .thenReturn(true);

        when(authorization.isValidCredential(
                INVALID_TOKEN))
                .thenReturn(false);

        when(pool.getConnection())
                .thenReturn(connection);

        when(connection.prepareStatement(
                anyString()))
                .thenReturn(statement);

        when(statement.executeQuery())
                .thenReturn(result);

        when(result.next())
                .thenReturn(true);

        when(result.getString(1))
                .thenReturn(
                    "PENDIENTE_CONFIGURACION"
                );

        when(result.getBoolean(2))
                .thenReturn(true);

        when(result.getBoolean(3))
                .thenReturn(true);
    }

    // =====================================================
    // 1. AUTORIZACION CORRECTA
    // =====================================================

    @Test
    void authorizeValidRequest()
            throws Exception {

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(status().isOk())

        .andExpect(
            jsonPath("$.authorized")
                .value(true)
        )

        .andExpect(
            jsonPath("$.code")
                .value("AUTORIZACION_VALIDA")
        )

        .andExpect(
            header().string(
                HttpHeaders.CACHE_CONTROL,
                "no-store"
            )
        );

        verify(pool).getConnection();

        verify(connection, never())
                .commit();

        verify(connection, never())
                .rollback();

        verify(connection).close();
    }

    // =====================================================
    // 2. TOKEN AUSENTE
    // =====================================================

    @Test
    void rejectMissingToken()
            throws Exception {

        mvc.perform(
            post(AUTHORIZE)
        )

        .andExpect(
            status().isUnauthorized()
        );

        verify(pool, never())
                .getConnection();
    }

    // =====================================================
    // 3. TOKEN INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidToken()
            throws Exception {

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    INVALID_TOKEN
                )
        )

        .andExpect(
            status().isUnauthorized()
        );

        verify(pool, never())
                .getConnection();
    }

    // =====================================================
    // 4. ENCABEZADOS DUPLICADOS
    // =====================================================

    @Test
    void rejectMultipleAuthorizationHeaders()
            throws Exception {

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isUnauthorized()
        );

        verify(pool, never())
                .getConnection();
    }

    // =====================================================
    // 5. POSTGRESQL NO DISPONIBLE
    // =====================================================

    @Test
    void rejectUnavailableDatabase()
            throws Exception {

        when(pool.getConnection())
                .thenThrow(
                    new SQLException(
                        "Error ficticio de conexion"
                    )
                );

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isServiceUnavailable()
        )

        .andExpect(
            jsonPath("$.authorized")
                .value(false)
        )

        .andExpect(
            jsonPath("$.code")
                .value(
                    "CONFIGURACION_NO_VERIFICADA"
                )
        );
    }

    // =====================================================
    // 6. DESTINO INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidDatabaseDestination()
            throws Exception {

        when(result.getBoolean(2))
                .thenReturn(false);

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isServiceUnavailable()
        );
    }

    // =====================================================
    // 7. CONFIGURACION YA EXISTENTE
    // =====================================================

    @Test
    void rejectExistingConfiguration()
            throws Exception {

        when(result.getBoolean(3))
                .thenReturn(false);

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isConflict()
        )

        .andExpect(
            jsonPath("$.authorized")
                .value(false)
        )

        .andExpect(
            jsonPath("$.code")
                .value(
                    "CONFIGURACION_NO_DISPONIBLE"
                )
        );
    }

    // =====================================================
    // 8. INSTALACION OPERATIVA
    // =====================================================

    @Test
    void rejectOperationalInstallation()
            throws Exception {

        when(result.getString(1))
                .thenReturn("OPERATIVO");

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isConflict()
        );
    }

    // =====================================================
    // 9. INSTALACION NO REGISTRADA
    // =====================================================

    @Test
    void rejectMissingInstallation()
            throws Exception {

        when(result.next())
                .thenReturn(false);

        mvc.perform(

            post(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isServiceUnavailable()
        );
    }

    // =====================================================
    // 10. DENEGAR RUTAS NO AUTORIZADAS
    // =====================================================

    @Test
    void denyOtherInstitutionSetupOperations()
            throws Exception {

        mvc.perform(

            get(AUTHORIZE)

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isForbidden()
        );

        mvc.perform(

            post(BASE + "/initialize")

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(
            status().isForbidden()
        );

        verify(pool, never())
                .getConnection();
    }

    // =====================================================
    // 11. CONSERVAR PROTECCION DEL SETUP TECNICO
    // =====================================================

    @Test
    void preserveTechnicalSetupProtection()
            throws Exception {

        mvc.perform(

            post("/api/core/installation/initialize")

                .header(
                    HttpHeaders.AUTHORIZATION,
                    VALID_TOKEN
                )
        )

        .andExpect(response -> {

            int status =
                response.getResponse()
                        .getStatus();

            assertTrue(
                status == 401 || status == 403
            );
        });
    }

    // =====================================================
    // 12. CONSERVAR ESTADO PUBLICO DEL CORE
    // =====================================================

    @Test
    void preservePublicCoreStatus()
            throws Exception {

        mvc.perform(
            get("/api/core/status")
        )

        .andExpect(
            status().isOk()
        );
    }
}
