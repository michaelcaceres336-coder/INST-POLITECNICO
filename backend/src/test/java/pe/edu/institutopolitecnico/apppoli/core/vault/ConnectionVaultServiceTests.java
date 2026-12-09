package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class ConnectionVaultServiceTests {

    @TempDir
    Path directory;

    private final VaultCryptoService crypto =
            new VaultCryptoService();

    private SecretKey key;

    private ConnectionVaultService vault;

    private final byte[] data =
            "CREDENCIALES_FICTICIAS_APP_POLI"
                    .getBytes(StandardCharsets.UTF_8);

    @BeforeEach
    void setup() throws Exception {

        if (Files.getFileAttributeView(
                directory,
                PosixFileAttributeView.class) != null) {

            Files.setPosixFilePermissions(
                    directory,
                    PosixFilePermissions.fromString("rwx------")
            );
        }

        key = crypto.generateKey();

        vault = new ConnectionVaultService(
                crypto,
                () -> key,
                directory.toString()
        );
    }

    @Test
    void saveAndRecoverVault() throws Exception {

        vault.saveNew(data);

        Path file = directory.resolve("connection.vault");

        assertTrue(Files.exists(file));

        assertFalse(Arrays.equals(
                data, Files.readAllBytes(file)
        ));

        ConnectionVaultService reader =
                new ConnectionVaultService(
                        crypto,
                        () -> key,
                        directory.toString()
                );

        assertArrayEquals(data, reader.load());
    }

    @Test
    void rejectOverwrite() throws Exception {

        vault.saveNew(data);

        assertThrows(
                FileAlreadyExistsException.class,
                () -> vault.saveNew(new byte[]{1, 2, 3})
        );

        assertArrayEquals(data, vault.load());
    }

    @Test
    void rejectMissingVault() {

        assertThrows(
                NoSuchFileException.class,
                vault::load
        );
    }

    @Test
    void rejectModifiedVault() throws Exception {

        vault.saveNew(data);

        Path file = directory.resolve("connection.vault");

        byte[] encrypted = Files.readAllBytes(file);

        encrypted[encrypted.length - 1] ^= 1;

        Files.write(file, encrypted);

        assertThrows(
                GeneralSecurityException.class,
                vault::load
        );
    }

    @Test
    void rejectIncorrectKey() throws Exception {

        vault.saveNew(data);

        SecretKey incorrectKey = crypto.generateKey();

        ConnectionVaultService reader =
                new ConnectionVaultService(
                        crypto,
                        () -> incorrectKey,
                        directory.toString()
                );

        assertThrows(
                GeneralSecurityException.class,
                reader::load
        );
    }

    @Test
    void rejectUnavailableKey() {

        ConnectionVaultService unavailable =
                new ConnectionVaultService(
                        crypto,
                        () -> {
                            throw new GeneralSecurityException(
                                    "Clave no disponible"
                            );
                        },
                        directory.toString()
                );

        assertThrows(
                GeneralSecurityException.class,
                () -> unavailable.saveNew(data)
        );

        assertFalse(Files.exists(
                directory.resolve("connection.vault")
        ));
    }

    @Test
    void rejectOversizedContent() {

        byte[] oversized = new byte[65537];

        assertThrows(
                IllegalArgumentException.class,
                () -> vault.saveNew(oversized)
        );
    }
}