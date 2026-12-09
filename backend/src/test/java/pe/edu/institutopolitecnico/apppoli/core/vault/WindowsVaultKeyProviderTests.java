package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;
import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.*;

@EnabledOnOs(OS.WINDOWS)
class WindowsVaultKeyProviderTests {

    @TempDir
    Path directory;

    private final VaultCryptoService crypto =
            new VaultCryptoService();

    @Test
    void storeAndLoadKey() throws Exception {

        Path file = directory.resolve("vault.key.protected");

        SecretKey originalKey = crypto.generateKey();

        WindowsVaultKeyProvider writer =
                new WindowsVaultKeyProvider(file);

        writer.storeNewKey(originalKey);

        WindowsVaultKeyProvider reader =
                new WindowsVaultKeyProvider(file);

        SecretKey recoveredKey = reader.loadKey();

        assertTrue(Files.exists(file));

        assertArrayEquals(
                originalKey.getEncoded(),
                recoveredKey.getEncoded()
        );
    }

    @Test
    void rejectKeyOverwrite() throws Exception {

        Path file = directory.resolve("vault.key.protected");

        WindowsVaultKeyProvider provider =
                new WindowsVaultKeyProvider(file);

        SecretKey originalKey = crypto.generateKey();

        provider.storeNewKey(originalKey);

        assertThrows(
                FileAlreadyExistsException.class,
                () -> provider.storeNewKey(crypto.generateKey())
        );

        assertArrayEquals(
                originalKey.getEncoded(),
                provider.loadKey().getEncoded()
        );
    }

    @Test
    void rejectMissingKey() {

        WindowsVaultKeyProvider provider =
                new WindowsVaultKeyProvider(
                        directory.resolve("missing.key")
                );

        assertThrows(
                NoSuchFileException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectCorruptedKey() throws Exception {

        Path file = directory.resolve("vault.key.protected");

        Files.write(file, new byte[]{1, 2, 3, 4});

        WindowsVaultKeyProvider provider =
                new WindowsVaultKeyProvider(file);

        assertThrows(
                GeneralSecurityException.class,
                provider::loadKey
        );
    }

    @Test
    void rejectInvalidKeyLength() {

        Path file = directory.resolve("vault.key.protected");

        WindowsVaultKeyProvider provider =
                new WindowsVaultKeyProvider(file);

        SecretKey invalidKey =
                new SecretKeySpec(new byte[16], "AES");

        assertThrows(
                GeneralSecurityException.class,
                () -> provider.storeNewKey(invalidKey)
        );

        assertFalse(Files.exists(file));
    }
}