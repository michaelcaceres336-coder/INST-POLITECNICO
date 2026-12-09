package pe.edu.institutopolitecnico.apppoli.core.vault;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

public class LinuxVaultKeyProvider implements VaultKeyProvider {

    private static final int KEY_LENGTH = 32;

    private static final String CREDENTIAL_NAME =
            "app-poli-vault-key";

    private final Path credentialsDirectory;

    public LinuxVaultKeyProvider(Path credentialsDirectory) {

        this.credentialsDirectory =
                Objects.requireNonNull(credentialsDirectory);

        if (!credentialsDirectory.isAbsolute()) {
            throw new IllegalArgumentException(
                    "El directorio de credenciales debe ser absoluto"
            );
        }
    }

    @Override
    public SecretKey loadKey()
            throws IOException, GeneralSecurityException {

        Path keyFile =
                credentialsDirectory.resolve(CREDENTIAL_NAME);

        BasicFileAttributes attributes = Files.readAttributes(
                keyFile,
                BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isRegularFile()) {
            throw new GeneralSecurityException(
                    "Archivo de credencial invalido"
            );
        }

        byte[] rawKey = new byte[KEY_LENGTH + 1];

        try (InputStream input = Files.newInputStream(
                keyFile,
                LinkOption.NOFOLLOW_LINKS)) {

            int length = input.readNBytes(
                    rawKey, 0, rawKey.length
            );

            if (length != KEY_LENGTH) {
                throw new GeneralSecurityException(
                        "Se requiere una clave AES de 256 bits"
                );
            }

            return new SecretKeySpec(
                    rawKey, 0, KEY_LENGTH, "AES"
            );

        } finally {
            Arrays.fill(rawKey, (byte) 0);
        }
    }
}