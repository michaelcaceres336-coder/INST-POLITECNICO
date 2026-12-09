package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.SecretKey;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class VaultInitializationTests {

    @TempDir
    Path directory;

    private final VaultCryptoService crypto =
            new VaultCryptoService();

    private SecretKey key;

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
    }

    private ConnectionVaultService service(
            VaultKeyProvider provider) {

        return new ConnectionVaultService(
                crypto,
                provider,
                directory.toString()
        );
    }

    @Test
    void initializeWithExistingKey() throws Exception {

        service(() -> key).initializeNew(data);

        assertTrue(Files.exists(
                directory.resolve("installation.marker")
        ));

        assertTrue(Files.exists(
                directory.resolve("connection.vault")
        ));

        assertArrayEquals(
                data,
                service(() -> key).load()
        );
    }

    @Test
    void rejectSecondInitialization() throws Exception {

        ConnectionVaultService vault = service(() -> key);

        vault.initializeNew(data);

        assertThrows(
                GeneralSecurityException.class,
                () -> vault.initializeNew(new byte[]{1, 2, 3})
        );

        assertArrayEquals(data, vault.load());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "connection.vault",
            "vault.key.protected",
            "connection.properties"
    })
    void rejectOrphanFile(String filename) throws Exception {

        Files.createFile(directory.resolve(filename));

        assertThrows(
                GeneralSecurityException.class,
                () -> service(() -> key).initializeNew(data)
        );

        assertFalse(Files.exists(
                directory.resolve("installation.marker")
        ));
    }

    @Test
    void rejectUnavailableKey() {

        VaultKeyProvider unavailable = () -> {
            throw new GeneralSecurityException(
                    "Clave no disponible"
            );
        };

        assertThrows(
                GeneralSecurityException.class,
                () -> service(unavailable).initializeNew(data)
        );

        assertFalse(Files.exists(
                directory.resolve("installation.marker")
        ));
    }

    @Test
    void rejectInvalidPayload() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service(() -> key).initializeNew(new byte[0])
        );

        assertFalse(Files.exists(
                directory.resolve("installation.marker")
        ));
    }

    @Test
    void preserveMarkerAfterFailure() {

        AtomicInteger calls = new AtomicInteger();

        VaultKeyProvider provider = () -> {

            if (calls.incrementAndGet() == 1) {
                return key;
            }

            throw new GeneralSecurityException(
                    "Fallo simulado"
            );
        };

        assertThrows(
                GeneralSecurityException.class,
                () -> service(provider).initializeNew(data)
        );

        assertTrue(Files.exists(
                directory.resolve("installation.marker")
        ));

        assertFalse(Files.exists(
                directory.resolve("connection.vault")
        ));

        assertThrows(
                GeneralSecurityException.class,
                () -> service(() -> key).initializeNew(data)
        );
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void initializeWindowsVault() throws Exception {

        Path keyFile =
                directory.resolve("vault.key.protected");

        WindowsVaultKeyProvider provider =
                new WindowsVaultKeyProvider(keyFile);

        service(provider).initializeNew(data);

        assertTrue(Files.exists(keyFile));

        WindowsVaultKeyProvider reader =
                new WindowsVaultKeyProvider(keyFile);

        assertArrayEquals(
                data,
                service(reader).load()
        );
    }
}