package pe.edu.institutopolitecnico.apppoli.core.vault;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinCrypt;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;

public class WindowsVaultKeyProvider implements VaultKeyProvider {

    private static final int KEY_LENGTH = 32;
    private static final int MAX_FILE_SIZE = 65536;

    private final Path keyFile;

    public WindowsVaultKeyProvider(Path keyFile) {
        this.keyFile = keyFile;
    }

    public void storeNewKey(SecretKey key)
            throws IOException, GeneralSecurityException {

        validatePlatform();

        if (key == null || !"AES".equalsIgnoreCase(key.getAlgorithm())) {
            throw new GeneralSecurityException("Clave AES invalida");
        }

        byte[] rawKey = key.getEncoded();

        if (rawKey == null) {
            throw new GeneralSecurityException("Clave no exportable");
        }

        try {
            if (rawKey.length != KEY_LENGTH) {
                throw new GeneralSecurityException(
                        "Se requiere una clave AES de 256 bits"
                );
            }

            byte[] protectedKey = Crypt32Util.cryptProtectData(
                    rawKey,
                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN
            );

            Files.write(
                    keyFile,
                    protectedKey,
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE
            );

        } catch (Win32Exception e) {

            throw new GeneralSecurityException(
                    "No se pudo proteger la clave mediante DPAPI", e
            );

        } finally {
            Arrays.fill(rawKey, (byte) 0);
        }
    }

    @Override
    public SecretKey loadKey()
            throws IOException, GeneralSecurityException {

        validatePlatform();

        byte[] protectedKey;

        try (InputStream input = Files.newInputStream(
                keyFile, LinkOption.NOFOLLOW_LINKS)) {

            protectedKey = input.readNBytes(MAX_FILE_SIZE + 1);
        }

        if (protectedKey.length == 0
                || protectedKey.length > MAX_FILE_SIZE) {

            throw new GeneralSecurityException(
                    "Archivo de clave protegida invalido"
            );
        }

        byte[] rawKey = null;

        try {
            rawKey = Crypt32Util.cryptUnprotectData(
                    protectedKey,
                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN
            );

            if (rawKey.length != KEY_LENGTH) {
                throw new GeneralSecurityException(
                        "Longitud de clave invalida"
                );
            }

            return new SecretKeySpec(rawKey, "AES");

        } catch (Win32Exception e) {

            throw new GeneralSecurityException(
                    "No se pudo recuperar la clave mediante DPAPI", e
            );

        } finally {

            if (rawKey != null) {
                Arrays.fill(rawKey, (byte) 0);
            }
        }
    }

    private void validatePlatform()
            throws GeneralSecurityException {

        if (!Platform.isWindows()) {
            throw new GeneralSecurityException(
                    "Este proveedor requiere Windows"
            );
        }
    }
}