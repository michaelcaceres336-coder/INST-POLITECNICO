package pe.edu.institutopolitecnico.apppoli.core.vault;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;

@Service
public class ConnectionVaultService {

    private static final String VAULT_NAME = "connection.vault";

    private static final int MAX_PAYLOAD_SIZE = 64 * 1024;

    // Version + IV + etiqueta de autenticacion GCM.
    private static final int MAX_VAULT_SIZE =
            MAX_PAYLOAD_SIZE + 1 + 12 + 16;

    private final VaultCryptoService crypto;
    private final VaultKeyProvider keyProvider;
    private final Path directory;

    public ConnectionVaultService(
            VaultCryptoService crypto,
            VaultKeyProvider keyProvider,
            @Value("${app-poli.setup.directory:${user.home}/.app-poli-v2/dev}")
            String directory) {

        this.crypto = crypto;
        this.keyProvider = keyProvider;
        this.directory = Path.of(directory)
                .toAbsolutePath()
                .normalize();
    }


    //inicio

    public synchronized void initializeNew(byte[] data)
        throws IOException, GeneralSecurityException {

    validatePayload(data);
    validateDirectory();

    requireAbsent("installation.marker");
    requireAbsent("connection.vault");
    requireAbsent("vault.key.protected");
    requireAbsent("connection.properties");

    // En Linux y Docker, la clave debe estar
    // disponible antes de iniciar la instalacion.
    if (!(keyProvider instanceof WindowsVaultKeyProvider)) {
        keyProvider.loadKey();
    }

    Path marker = directory.resolve("installation.marker");

    // Reservar la instalacion sin permitir sobrescritura.
    try (FileChannel channel = FileChannel.open(
            marker,
            StandardOpenOption.CREATE_NEW,
            StandardOpenOption.WRITE)) {

        ByteBuffer buffer = ByteBuffer.wrap(new byte[]{1});

        while (buffer.hasRemaining()) {
            channel.write(buffer);
        }

        channel.force(true);
    }

    // Windows genera y protege su propia clave.
    if (keyProvider instanceof WindowsVaultKeyProvider windowsProvider) {

        SecretKey key = crypto.generateKey();

        windowsProvider.storeNewKey(key);
    }

    // Guardar la informacion cifrada.
    saveNew(data);
}


    //fin



    public void saveNew(byte[] data)
            throws IOException, GeneralSecurityException {

        validatePayload(data);

        validateDirectory();

        SecretKey key = keyProvider.loadKey();

        byte[] encrypted = crypto.encrypt(data, key);

        Path vaultFile = directory.resolve(VAULT_NAME);

        Path temporaryFile = Files.createTempFile(
                directory,
                ".connection-",
                ".tmp"
        );

        try {

            try (FileChannel channel = FileChannel.open(
                    temporaryFile,
                    StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS)) {

                ByteBuffer buffer = ByteBuffer.wrap(encrypted);

                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }

                channel.force(true);
            }

            // Publicar el archivo sin reemplazar uno existente.
            Files.createLink(vaultFile, temporaryFile);

        } finally {

            Files.deleteIfExists(temporaryFile);
        }
    }

    public byte[] load()
            throws IOException, GeneralSecurityException {

        validateDirectory();

        Path vaultFile = directory.resolve(VAULT_NAME);

        BasicFileAttributes attributes = Files.readAttributes(
                vaultFile,
                BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isRegularFile()) {

            throw new GeneralSecurityException(
                    "Archivo de boveda invalido"
            );
        }

        byte[] encrypted;

        try (InputStream input = Files.newInputStream(
                vaultFile,
                LinkOption.NOFOLLOW_LINKS)) {

            encrypted = input.readNBytes(MAX_VAULT_SIZE + 1);
        }

        if (encrypted.length > MAX_VAULT_SIZE) {

            throw new GeneralSecurityException(
                    "Archivo de boveda demasiado grande"
            );
        }

        SecretKey key = keyProvider.loadKey();

        return crypto.decrypt(encrypted, key);
    }

    private void validateDirectory()
            throws IOException, GeneralSecurityException {

        if (!Files.isDirectory(
                directory, LinkOption.NOFOLLOW_LINKS)) {

            throw new GeneralSecurityException(
                    "Directorio de boveda no disponible"
            );
        }

        PosixFileAttributeView posix =
                Files.getFileAttributeView(
                        directory,
                        PosixFileAttributeView.class,
                        LinkOption.NOFOLLOW_LINKS
                );

        if (posix != null
                && !posix.readAttributes().permissions().equals(
                    PosixFilePermissions.fromString("rwx------"))) {

            throw new GeneralSecurityException(
                    "El directorio requiere permisos 0700"
            );
        }
    }

    private void requireAbsent(String filename)
        throws GeneralSecurityException {

    Path file = directory.resolve(filename);

    if (!Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) {

        throw new GeneralSecurityException(
                "La instalacion contiene archivos existentes o inaccesibles"
        );
    }
}

private void validatePayload(byte[] data) {

    if (data == null
            || data.length == 0
            || data.length > MAX_PAYLOAD_SIZE) {

        throw new IllegalArgumentException(
                "Tamano de contenido invalido"
        );
    }
}
}