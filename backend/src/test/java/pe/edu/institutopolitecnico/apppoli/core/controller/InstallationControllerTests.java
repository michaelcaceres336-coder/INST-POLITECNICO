package pe.edu.institutopolitecnico.apppoli.core.controller;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class InstallationControllerTests {

    @TempDir
    Path directory;

    @Test
    void detectUnconfiguredInstallation() {

        assertEquals(
                "SIN_CONFIGURAR",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void detectMissingDirectory() {

        assertEquals(
                "SIN_CONFIGURAR",
                InstallationController.detectStatus(
                        directory.resolve("missing"), true
                )
        );
    }

    @Test
    void rejectOrphanMarker() throws Exception {

        Files.createFile(directory.resolve("installation.marker"));

        assertEquals(
                "ERROR_CONFIGURACION",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void rejectOrphanVault() throws Exception {

        Files.createFile(directory.resolve("connection.vault"));

        assertEquals(
                "ERROR_CONFIGURACION",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void rejectOrphanKey() throws Exception {

        Files.createFile(directory.resolve("vault.key.protected"));

        assertEquals(
                "ERROR_CONFIGURACION",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void rejectLegacyConfiguration() throws Exception {

        Files.createFile(directory.resolve("connection.properties"));

        assertEquals(
                "ERROR_CONFIGURACION",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void detectLockedWindowsVault() throws Exception {

        Files.createFile(directory.resolve("installation.marker"));
        Files.createFile(directory.resolve("connection.vault"));

        assertEquals(
                "BOVEDA_BLOQUEADA",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void detectWindowsInstallation() throws Exception {

        Files.createFile(directory.resolve("installation.marker"));
        Files.createFile(directory.resolve("connection.vault"));
        Files.createFile(directory.resolve("vault.key.protected"));

        assertEquals(
                "PENDIENTE_VALIDACION",
                InstallationController.detectStatus(directory, true)
        );
    }

    @Test
    void detectLinuxInstallation() throws Exception {

        Files.createFile(directory.resolve("installation.marker"));
        Files.createFile(directory.resolve("connection.vault"));

        assertEquals(
                "PENDIENTE_VALIDACION",
                InstallationController.detectStatus(directory, false)
        );
    }
}