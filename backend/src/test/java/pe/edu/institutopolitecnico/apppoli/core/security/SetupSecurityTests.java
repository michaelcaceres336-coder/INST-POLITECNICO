package pe.edu.institutopolitecnico.apppoli.core.security;

import pe.edu.institutopolitecnico.apppoli.core.database.PostgresConnectionService;
import pe.edu.institutopolitecnico.apppoli.core.service.ConnectionInstallationService;

import jakarta.servlet.Filter;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;

import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.time.Instant;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "app-poli.setup.enabled=true"
})
class SetupSecurityTests {

    // Token ficticio, exclusivamente para pruebas.
    private static final String TOKEN = "a".repeat(64);

    private static final String ENDPOINT =
            "/api/core/installation/test-connection";

    private static final String INITIALIZE_ENDPOINT =
            "/api/core/installation/initialize";

    private static final String BODY = """
            {
                "host": "BD",
                "port": 5432,
                "database": "politecnica_v2_dev",
                "username": "admin",
                "password": "CLAVE_FICTICIA"
            }
            """;

    private static final String INITIALIZE_BODY = """
            {
                "connection": %s,
                "confirmedDatabase": "politecnica_v2_dev"
            }
            """.formatted(BODY);

    @TempDir
    static Path directory;

    @Autowired
    WebApplicationContext context;

    @Autowired
    @Qualifier("springSecurityFilterChain")
    Filter securityFilter;

    @MockitoBean
    ConnectionInstallationService service;

    private MockMvc mvc;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry)
            throws Exception {

        String hash = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256")
                        .digest(
                                TOKEN.getBytes(
                                        StandardCharsets.US_ASCII
                                )
                        )
        );

        String expiration =
                Instant.now().plusSeconds(600).toString();

        registry.add(
                "app-poli.setup.directory",
                () -> directory.toString()
        );

        registry.add(
                "app-poli.setup.token-sha256",
                () -> hash
        );

        registry.add(
                "app-poli.setup.token-expires-at",
                () -> expiration
        );
    }

    @BeforeEach
    void setup() {

        mvc = MockMvcBuilders
                .webAppContextSetup(context)
                .addFilters(securityFilter)
                .build();
    }

    @Test
    void allowPublicStatus() throws Exception {

        mvc.perform(get("/api/core/status"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/core/installation/status"))
                .andExpect(status().isOk());
    }

    @Test
    void rejectMissingToken() throws Exception {

        mvc.perform(post(ENDPOINT)
                .contentType("application/json")
                .content(BODY))

                .andExpect(status().isUnauthorized());

        verifyNoInteractions(service);
    }

    @Test
    void rejectIncorrectToken() throws Exception {

        mvc.perform(post(ENDPOINT)
                .header(
                        "Authorization",
                        "Bearer " + "b".repeat(64)
                )
                .contentType("application/json")
                .content(BODY))

                .andExpect(status().isUnauthorized());

        verifyNoInteractions(service);
    }

    @Test
    void allowValidToken() throws Exception {

        when(service.testConnection(any()))
                .thenReturn(
                        new PostgresConnectionService.ConnectionResult(
                                "politecnica_v2_dev",
                                "admin"
                        )
                );

        mvc.perform(post(ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content(BODY))

                .andExpect(status().isOk())
                .andExpect(
                        jsonPath("$.status")
                                .value("CONEXION_VERIFICADA")
                );

        verify(service).testConnection(any());
    }

    @Test
    void rejectInvalidJson() throws Exception {

        mvc.perform(post(ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content("JSON_INVALIDO"))

                .andExpect(status().isBadRequest());

        verifyNoInteractions(service);
    }

    @Test
    void rejectExistingInstallation() throws Exception {

        Path marker =
                directory.resolve("installation.marker");

        Files.createFile(marker);

        try {

            mvc.perform(post(ENDPOINT)
                    .header("Authorization", "Bearer " + TOKEN)
                    .contentType("application/json")
                    .content(BODY))

                    .andExpect(status().isConflict());

            verifyNoInteractions(service);

        } finally {

            Files.deleteIfExists(marker);
        }
    }

    @Test
    void sanitizeDatabaseError() throws Exception {

        when(service.testConnection(any()))
                .thenThrow(
                        new SQLException(
                                "CLAVE_FICTICIA",
                                "08001"
                        )
                );

        var result = mvc.perform(post(ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content(BODY))

                .andExpect(status().is(422))
                .andReturn();

        assertFalse(
                result.getResponse()
                        .getContentAsString()
                        .contains("CLAVE_FICTICIA")
        );
    }

    @Test
    void rejectInitializationWithoutToken() throws Exception {

        mvc.perform(post(INITIALIZE_ENDPOINT)
                .contentType("application/json")
                .content(INITIALIZE_BODY))

                .andExpect(status().isUnauthorized());

        verifyNoInteractions(service);
    }

    @Test
    void initializeWithValidToken() throws Exception {

        mvc.perform(post(INITIALIZE_ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content(INITIALIZE_BODY))

                .andExpect(status().isCreated())
                .andExpect(
                        jsonPath("$.status")
                                .value("CONFIGURACION_GUARDADA")
                );

        verify(service).initialize(
                any(),
                eq("politecnica_v2_dev")
        );
    }

    @Test
    void rejectRepeatedInitialization() throws Exception {

        Path marker =
                directory.resolve("installation.marker");

        Files.createFile(marker);

        try {

            mvc.perform(post(INITIALIZE_ENDPOINT)
                    .header("Authorization", "Bearer " + TOKEN)
                    .contentType("application/json")
                    .content(INITIALIZE_BODY))

                    .andExpect(status().isConflict());

            verifyNoInteractions(service);

        } finally {

            Files.deleteIfExists(marker);
        }
    }

    @Test
    void rejectIncompleteInitialization() throws Exception {

        mvc.perform(post(INITIALIZE_ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content("{}"))

                .andExpect(status().isBadRequest());

        verifyNoInteractions(service);
    }

    @Test
    void sanitizeVaultError() throws Exception {

        doThrow(
                new GeneralSecurityException("CLAVE_FICTICIA")
        ).when(service).initialize(any(), anyString());

        var result = mvc.perform(post(INITIALIZE_ENDPOINT)
                .header("Authorization", "Bearer " + TOKEN)
                .contentType("application/json")
                .content(INITIALIZE_BODY))

                .andExpect(status().isServiceUnavailable())
                .andReturn();

        assertFalse(
                result.getResponse()
                        .getContentAsString()
                        .contains("CLAVE_FICTICIA")
        );
    }

    @Test
    void rejectDisabledAndExpiredTokens() throws Exception {

        var configuration =
                new SetupSecurityConfiguration();

        var disabled =
                configuration.setupTokenIntrospector(
                        false,
                        "",
                        ""
                );

        assertThrows(
                BadOpaqueTokenException.class,
                () -> disabled.introspect(TOKEN)
        );

        String hash = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256")
                        .digest(
                                TOKEN.getBytes(
                                        StandardCharsets.US_ASCII
                                )
                        )
        );

        var expired =
                configuration.setupTokenIntrospector(
                        true,
                        hash,
                        Instant.now().minusSeconds(60).toString()
                );

        assertThrows(
                BadOpaqueTokenException.class,
                () -> expired.introspect(TOKEN)
        );
    }
}