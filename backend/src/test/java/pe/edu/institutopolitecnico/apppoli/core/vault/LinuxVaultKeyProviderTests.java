package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.NoSuchFileException;
import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.*;

class LinuxVaultKeyProviderTests {

    @TempDir
    Path directory;

    private final VaultCryptoService crypto =
            new VaultCryptoService();

    @Test
    void loadValidKey() throws Exception {

        SecretKey originalKey = crypto.generateKey();

        Files.write(
                directory.resolve("app-poli-vault-key"),
                originalKey.getEncoded()
        );

        LinuxVaultKeyProvider provider =
                new LinuxVaultKeyProvider(directory);

        SecretKey recoveredKey = provider.loadKey();

        assertEquals("AES", recoveredKey.getAlgorithm());

        assertArrayEquals(
                originalKey.getEncoded(),
                recoveredKey.getEncoded()
        );
    }

    @Test
    void rejectMissingKey() {

        LinuxVaultKeyProvider provider =
                new LinuxVaultKeyProvider(directory);

        assertThrows(
                NoSuchFileException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectShortKey() throws Exception {

        Files.write(
                directory.resolve("app-poli-vault-key"),
                new byte[16]
        );

        LinuxVaultKeyProvider provider =
                new LinuxVaultKeyProvider(directory);

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectLongKey() throws Exception {

        Files.write(
                directory.resolve("app-poli-vault-key"),
                new byte[64]
        );

        LinuxVaultKeyProvider provider =
                new LinuxVaultKeyProvider(directory);

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectDirectoryInsteadOfKey() throws Exception {

        Files.createDirectory(
                directory.resolve("app-poli-vault-key")
        );

        LinuxVaultKeyProvider provider =
                new LinuxVaultKeyProvider(directory);

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }
}