package pe.edu.institutopolitecnico.apppoli.core.controller;

import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner;
import pe.edu.institutopolitecnico.apppoli.core.service.InstallationRecoveryRunner.RecoveryStatus;

import com.sun.jna.Platform;

import jakarta.servlet.Filter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "app-poli.setup.enabled=false",
        "app-poli.recovery.enabled=false"
})
class InstallationStateControllerTests {

    private static final String ENDPOINT =
            "/api/core/installation/state";

    @TempDir
    static Path directory;

    @Autowired
    WebApplicationContext context;

    @Autowired
    @Qualifier("springSecurityFilterChain")
    Filter securityFilter;

    @MockitoBean
    InstallationRecoveryRunner recovery;

    private MockMvc mvc;

    @DynamicPropertySource
    static void properties(
            DynamicPropertyRegistry registry) {

        registry.add(
                "app-poli.setup.directory",
                () -> directory.toString()
        );
    }

    @BeforeEach
    void setup() {

        mvc = MockMvcBuilders
                .webAppContextSetup(context)
                .addFilters(securityFilter)
                .build();
    }

    @AfterEach
    void cleanup() throws Exception {

        Files.deleteIfExists(
                directory.resolve("installation.marker")
        );

        Files.deleteIfExists(
                directory.resolve("connection.vault")
        );

        Files.deleteIfExists(
                directory.resolve("vault.key.protected")
        );
    }

    private void createInstallation() throws Exception {

        Files.write(
                directory.resolve("installation.marker"),
                new byte[]{1}
        );

        Files.write(
                directory.resolve("connection.vault"),
                new byte[]{1}
        );

        if (Platform.isWindows()) {

            Files.write(
                    directory.resolve("vault.key.protected"),
                    new byte[]{1}
            );
        }
    }

    @Test
    void reportUnconfiguredInstallation() throws Exception {

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.CONEXION_VERIFICADA
                );

        mvc.perform(get(ENDPOINT))

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.application")
                        .value("APP_POLI V2"))

                .andExpect(jsonPath("$.installationStatus")
                        .value("SIN_CONFIGURAR"))

                .andExpect(jsonPath("$.state")
                        .value("SIN_CONFIGURAR"));
    }

    @Test
    void reportIncompleteInstallation() throws Exception {

        Files.write(
                directory.resolve("installation.marker"),
                new byte[]{1}
        );

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.NO_EJECUTADA
                );

        mvc.perform(get(ENDPOINT))

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.state")
                        .value("ERROR_CONFIGURACION"));
    }

    @Test
    void reportVerifiedInstallation() throws Exception {

        createInstallation();

        when(recovery.getRecoveryStatus())
                .thenReturn(
                        RecoveryStatus.CONEXION_VERIFICADA
                );

        mvc.perform(get(ENDPOINT))

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.installationStatus")
                        .value("PENDIENTE_VALIDACION"))

                .andExpect(jsonPath("$.recoveryStatus")
                        .value("CONEXION_VERIFICADA"))

                .andExpect(jsonPath("$.state")
                        .value("CONEXION_VERIFICADA_AL_ARRANQUE"))

                .andExpect(jsonPath("$.password")
                        .doesNotExist());

        mvc.perform(
                get("/api/core/installation/status")
        )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.installationStatus")
                        .value("PENDIENTE_VALIDACION"));
    }

    @ParameterizedTest
    @EnumSource(
            value = RecoveryStatus.class,
            names = {
                    "ERROR_BOVEDA",
                    "ERROR_CONEXION",
                    "ERROR_CONFIGURACION"
            }
    )
    void reportRecoveryErrors(
            RecoveryStatus recoveryStatus)
            throws Exception {

        createInstallation();

        when(recovery.getRecoveryStatus())
                .thenReturn(recoveryStatus);

        mvc.perform(get(ENDPOINT))

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.state")
                        .value(recoveryStatus.name()));
    }

    @ParameterizedTest
    @EnumSource(
            value = RecoveryStatus.class,
            names = {
                    "NO_EJECUTADA",
                    "DESHABILITADA",
                    "SIN_CONFIGURAR",
                    "CONFIGURACION_NO_DISPONIBLE"
            }
    )
    void reportPendingValidation(
            RecoveryStatus recoveryStatus)
            throws Exception {

        createInstallation();

        when(recovery.getRecoveryStatus())
                .thenReturn(recoveryStatus);

        mvc.perform(get(ENDPOINT))

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.state")
                        .value("PENDIENTE_VALIDACION"));
    }
}