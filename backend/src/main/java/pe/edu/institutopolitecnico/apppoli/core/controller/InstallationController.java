package pe.edu.institutopolitecnico.apppoli.core.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/core/installation")
public class InstallationController {

    private final Path configDirectory;

    public InstallationController(
            @Value("${app-poli.setup.directory:${user.home}/.app-poli-v2/dev}")
            String directory) {

        this.configDirectory = Path.of(directory)
                .toAbsolutePath()
                .normalize();
    }

    @GetMapping("/status")
    public Map<String, String> status() {

        boolean windows = System.getProperty("os.name", "")
                .toLowerCase(Locale.ROOT)
                .startsWith("windows");

        return Map.of(
                "application", "APP_POLI V2",
                "installationStatus",
                detectStatus(configDirectory, windows)
        );
    }

    static String detectStatus(Path directory, boolean windows) {

        if (absent(directory)) {
            return "SIN_CONFIGURAR";
        }

        if (!Files.isDirectory(
                directory, LinkOption.NOFOLLOW_LINKS)) {

            return "ERROR_CONFIGURACION";
        }

        Path marker = directory.resolve("installation.marker");

        Path vault = directory.resolve("connection.vault");

        Path key = directory.resolve("vault.key.protected");

        Path legacy = directory.resolve("connection.properties");

        if (!absent(legacy)) {
            return "ERROR_CONFIGURACION";
        }

        if (absent(marker)
                && absent(vault)
                && absent(key)) {

            return "SIN_CONFIGURAR";
        }

        if (!regularReadable(marker)
                || !regularReadable(vault)) {

            return "ERROR_CONFIGURACION";
        }

        if (windows && !regularReadable(key)) {

            return "BOVEDA_BLOQUEADA";
        }

        if (!windows && !absent(key)) {

            return "ERROR_CONFIGURACION";
        }

        return "PENDIENTE_VALIDACION";
    }

    private static boolean absent(Path path) {

        return Files.notExists(
                path, LinkOption.NOFOLLOW_LINKS
        );
    }

    private static boolean regularReadable(Path path) {

        return Files.isRegularFile(
                path, LinkOption.NOFOLLOW_LINKS
        ) && Files.isReadable(path);
    }
}