package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Locale;

@Configuration(proxyBeanMethods = false)
public class VaultKeyProviderConfiguration {

    @Bean
    public VaultKeyProvider vaultKeyProvider(
            @Value("${app-poli.setup.directory:${user.home}/.app-poli-v2/dev}")
            String directory) {

        return selectProvider(
                System.getProperty("os.name", ""),
                Path.of(directory),
                System.getenv("CREDENTIALS_DIRECTORY")
        );
    }

    static VaultKeyProvider selectProvider(
            String osName,
            Path configDirectory,
            String credentialsDirectory) {

        String os = osName.toLowerCase(Locale.ROOT);

        if (os.startsWith("windows")) {

            return new WindowsVaultKeyProvider(
                    configDirectory.resolve("vault.key.protected")
            );
        }

        if (os.startsWith("linux")) {

            if (credentialsDirectory == null
                    || credentialsDirectory.isBlank()) {

                return unavailable(
                        "CREDENTIALS_DIRECTORY no configurado"
                );
            }

            try {

                Path directory = Path.of(credentialsDirectory);

                if (!directory.isAbsolute()) {
                    return unavailable(
                            "Directorio de credenciales no absoluto"
                    );
                }

                return new LinuxVaultKeyProvider(directory);

            } catch (InvalidPathException e) {

                return unavailable(
                        "Directorio de credenciales invalido"
                );
            }
        }

        return unavailable(
                "Sistema operativo no soportado"
        );
    }

    private static VaultKeyProvider unavailable(String message) {

        return () -> {
            throw new GeneralSecurityException(message);
        };
    }
}