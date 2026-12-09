package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.*;

class VaultKeyProviderConfigurationTests {

    @TempDir
    Path directory;

    @Test
    void selectWindowsProvider() {

        VaultKeyProvider provider =
                VaultKeyProviderConfiguration.selectProvider(
                        "Windows 11",
                        directory,
                        null
                );

        assertInstanceOf(
                WindowsVaultKeyProvider.class,
                provider
        );

        assertFalse(
                Files.exists(
                        directory.resolve("vault.key.protected")
                )
        );
    }

    @Test
    void selectLinuxProvider() {

        VaultKeyProvider provider =
                VaultKeyProviderConfiguration.selectProvider(
                        "Linux",
                        directory,
                        directory.toString()
                );

        assertInstanceOf(
                LinuxVaultKeyProvider.class,
                provider
        );
    }

    @Test
    void rejectMissingLinuxCredentials() {

        VaultKeyProvider provider =
                VaultKeyProviderConfiguration.selectProvider(
                        "Linux",
                        directory,
                        null
                );

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectRelativeLinuxDirectory() {

        VaultKeyProvider provider =
                VaultKeyProviderConfiguration.selectProvider(
                        "Linux",
                        directory,
                        "credentials"
                );

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectUnsupportedOperatingSystem() {

        VaultKeyProvider provider =
                VaultKeyProviderConfiguration.selectProvider(
                        "Mac OS X",
                        directory,
                        null
                );

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }
}