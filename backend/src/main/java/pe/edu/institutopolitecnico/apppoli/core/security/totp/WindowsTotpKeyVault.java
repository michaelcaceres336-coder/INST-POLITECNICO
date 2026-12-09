
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import pe.edu.institutopolitecnico.apppoli.core.vault.VaultDirectoryGuard;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Kernel32Util;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.platform.win32.Win32Exception;

import java.io.IOException;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

public final class WindowsTotpKeyVault
        implements TotpKeyProvider {

    // =====================================================
    // 1. CONFIGURACION
    // =====================================================

    public static final int KEY_VERSION = 1;

    private static final int MAX_MARKER_LENGTH = 256;

    private static final String KEY_FILENAME =
            "totp-key-v1.protected";

    private static final String MARKER_FILENAME =
            "totp-key-v1.marker";

    private static final String MARKER_DOMAIN =
            "APP_POLI:TOTP:KEY:V1:";

    private final Path directory;

    private final Path keyFile;

    private final Path markerFile;

    private final WindowsTotpKeyProtectionService protection;

    private final PathCheck directoryCheck;

    private final PathCheck fileCheck;


    // =====================================================
    // 2. CONSTRUCTOR PRINCIPAL
    //
    // vaultRoot corresponde a la boveda DEV existente.
    // No crea directorios ni archivos automaticamente.
    // =====================================================

    public WindowsTotpKeyVault(Path vaultRoot) {

        this(

            vaultRoot.toAbsolutePath()
                .normalize()
                .resolve("totp"),

            new WindowsTotpKeyProtectionService(),

            WindowsTotpKeyVault::verifyWindowsDirectory,

            WindowsTotpKeyVault::verifyWindowsFile
        );
    }


    // Constructor interno para pruebas aisladas.

    WindowsTotpKeyVault(
            Path directory,
            WindowsTotpKeyProtectionService protection,
            PathCheck directoryCheck,
            PathCheck fileCheck) {

        this.directory =
                Objects.requireNonNull(directory)
                    .toAbsolutePath()
                    .normalize();

        this.keyFile =
                this.directory.resolve(KEY_FILENAME);

        this.markerFile =
                this.directory.resolve(MARKER_FILENAME);

        this.protection =
                Objects.requireNonNull(protection);

        this.directoryCheck =
                Objects.requireNonNull(directoryCheck);

        this.fileCheck =
                Objects.requireNonNull(fileCheck);
    }


    // =====================================================
    // 3. INICIALIZACION EXPLICITA
    //
    // No debe ejecutarse automaticamente al arrancar.
    // El futuro coordinador debe autorizarla previamente.
    // =====================================================

    public void initializeNew(UUID installationId)
            throws IOException, GeneralSecurityException {

        validateContext(
            installationId,
            KEY_VERSION
        );

        directoryCheck.verify(directory);

        // notExists devuelve false si no puede
        // determinarse con seguridad la ausencia.

        if (!Files.notExists(
                    markerFile,
                    LinkOption.NOFOLLOW_LINKS)

                || !Files.notExists(
                    keyFile,
                    LinkOption.NOFOLLOW_LINKS)) {

            throw new GeneralSecurityException(
                "La boveda TOTP ya fue inicializada o requiere revision"
            );
        }

        byte[] protectedKey =
                protection.generateProtectedKey(
                    installationId,
                    KEY_VERSION
                );

        byte[] marker = null;

        byte[] recoveredKey = null;

        try {

            marker = buildMarker(

                installationId,

                protectedKey
            );

            // Reservar primero la inicializacion.
            // CREATE_NEW impide sobrescribir una marca.

            writeNew(
                markerFile,
                marker
            );

            // Registrar la clave protegida.

            writeNew(
                keyFile,
                protectedKey
            );

            // Verificar que puede recuperarse correctamente.

            recoveredKey = loadKey(

                installationId,

                KEY_VERSION
            );

        } finally {

            clear(protectedKey);

            clear(marker);

            clear(recoveredKey);
        }

        // Ante un fallo NO eliminamos la marca.
        // Una inicializacion parcial requiere revision.
    }


    // =====================================================
    // 4. RECUPERAR CLAVE EXISTENTE
    //
    // Nunca genera una clave nueva.
    // =====================================================

    @Override
    public int currentKeyVersion() {

        return KEY_VERSION;
    }

    @Override
    public byte[] loadKey(
            UUID installationId,
            int keyVersion)
            throws IOException, GeneralSecurityException {

        validateContext(
            installationId,
            keyVersion
        );

        directoryCheck.verify(directory);

        byte[] storedMarker = null;

        byte[] protectedKey = null;

        byte[] expectedMarker = null;

        try {

            storedMarker = readBounded(

                markerFile,

                MAX_MARKER_LENGTH
            );

            protectedKey = readBounded(

                keyFile,

                WindowsTotpKeyProtectionService
                    .MAX_PROTECTED_LENGTH
            );

            expectedMarker = buildMarker(

                installationId,

                protectedKey
            );

            if (!MessageDigest.isEqual(

                    storedMarker,

                    expectedMarker)) {

                throw new GeneralSecurityException(
                    "La identidad o integridad de la boveda TOTP no coincide"
                );
            }

            return protection.unprotect(

                installationId,

                keyVersion,

                protectedKey
            );

        } finally {

            clear(storedMarker);

            clear(protectedKey);

            clear(expectedMarker);
        }
    }


    // =====================================================
    // 5. CONSTRUIR MARCA DE INICIALIZACION
    //
    // Contiene el UUID y la huella SHA-256
    // del archivo protegido mediante DPAPI.
    //
    // No contiene la clave AES original.
    // =====================================================

    private byte[] buildMarker(
            UUID installationId,
            byte[] protectedKey)
            throws GeneralSecurityException {

        byte[] fingerprint =
                MessageDigest.getInstance("SHA-256")
                    .digest(protectedKey);

        try {

            String marker =

                    MARKER_DOMAIN

                    + installationId

                    + ":"

                    + HexFormat.of()
                        .formatHex(fingerprint)

                    + "\n";

            return marker.getBytes(
                StandardCharsets.US_ASCII
            );

        } finally {

            clear(fingerprint);
        }
    }


    // =====================================================
    // 6. CREAR ARCHIVO SIN SOBRESCRITURA
    // =====================================================

    private void writeNew(
            Path file,
            byte[] content)
            throws IOException, GeneralSecurityException {

        try (FileChannel channel =
                FileChannel.open(

                    file,

                    StandardOpenOption.CREATE_NEW,

                    StandardOpenOption.WRITE,

                    LinkOption.NOFOLLOW_LINKS
                )) {

            verifyFile(file);

            ByteBuffer buffer =
                    ByteBuffer.wrap(content);

            while (buffer.hasRemaining()) {

                channel.write(buffer);
            }

            channel.force(true);
        }

        verifyFile(file);
    }


    // =====================================================
    // 7. LECTURA LIMITADA Y SIN SEGUIR ENLACES
    // =====================================================

    private byte[] readBounded(
            Path file,
            int maximum)
            throws IOException, GeneralSecurityException {

        verifyFile(file);

        ByteBuffer buffer =
                ByteBuffer.allocate(maximum + 1);

        try (FileChannel channel =
                FileChannel.open(

                    file,

                    StandardOpenOption.READ,

                    LinkOption.NOFOLLOW_LINKS
                )) {

            while (buffer.hasRemaining()) {

                if (channel.read(buffer) == -1) {

                    break;
                }
            }

            int length = buffer.position();

            if (length <= 0 || length > maximum) {

                throw new GeneralSecurityException(
                    "Longitud de archivo de boveda incorrecta"
                );
            }

            return Arrays.copyOf(

                buffer.array(),

                length
            );

        } finally {

            clear(buffer.array());
        }
    }


    // =====================================================
    // 8. VALIDACION GENERAL DEL ARCHIVO
    // =====================================================

    private void verifyFile(Path file)
            throws IOException, GeneralSecurityException {

        if (!Files.isRegularFile(

                file,

                LinkOption.NOFOLLOW_LINKS)) {

            throw new GeneralSecurityException(
                "Archivo de boveda TOTP no disponible"
            );
        }

        fileCheck.verify(file);
    }


    // =====================================================
    // 9. REUTILIZAR PROTECTOR DE DIRECTORIOS
    // =====================================================

    private static void verifyWindowsDirectory(
            Path directory)
            throws IOException, GeneralSecurityException {

        if (!Platform.isWindows()) {

            throw new GeneralSecurityException(
                "Boveda TOTP DPAPI requiere Windows"
            );
        }

        Path parent = directory.getParent();

        if (parent == null) {

            throw new GeneralSecurityException(
                "Directorio padre incorrecto"
            );
        }

        // Verificar la boveda existente.

        new VaultDirectoryGuard(
            parent.toString()
        ).verify();

        // Verificar el directorio TOTP independiente.

        new VaultDirectoryGuard(
            directory.toString()
        ).verify();
    }


    // =====================================================
    // 10. VALIDAR PROPIETARIO Y ACL DEL ARCHIVO
    // =====================================================

    private static void verifyWindowsFile(Path file)
            throws IOException, GeneralSecurityException {

        try {

            int attributes =
                    Kernel32Util.getFileAttributes(
                        file.toString()
                    );

            if ((attributes
                    & WinNT.FILE_ATTRIBUTE_REPARSE_POINT) != 0) {

                throw new GeneralSecurityException(
                    "Archivo de boveda redirigido"
                );
            }

            var parentDescriptor =
                    Advapi32Util.getFileSecurityDescriptor(

                        file.getParent().toFile(),

                        false
                    );

            String expectedOwner =
                    Advapi32Util.convertSidToStringSid(
                        parentDescriptor.getOwner()
                    );

            var descriptor =
                    Advapi32Util.getFileSecurityDescriptor(

                        file.toFile(),

                        false
                    );

            String actualOwner =
                    Advapi32Util.convertSidToStringSid(
                        descriptor.getOwner()
                    );

            if (!expectedOwner.equals(actualOwner)) {

                throw new GeneralSecurityException(
                    "Propietario del archivo TOTP incorrecto"
                );
            }

            var acl =
                    descriptor.getDiscretionaryACL();

            if (acl == null) {

                throw new GeneralSecurityException(
                    "ACL del archivo TOTP no disponible"
                );
            }

            var entries = acl.getACEs();

            if (entries.length != 1

                    || !(entries[0] instanceof
                        WinNT.ACCESS_ALLOWED_ACE allowed)

                    || !expectedOwner.equals(
                        allowed.getSidString()
                    )

                    || allowed.Mask != WinNT.FILE_ALL_ACCESS

                    || (

                        allowed.AceFlags != 0

                        && allowed.AceFlags !=
                            WinNT.INHERITED_ACE
                    )) {

                throw new GeneralSecurityException(
                    "Permisos del archivo TOTP no autorizados"
                );
            }

        } catch (Win32Exception exception) {

            throw new GeneralSecurityException(
                "No se pudieron verificar los permisos TOTP",
                exception
            );
        }
    }


    // =====================================================
    // 11. VALIDAR CONTEXTO
    // =====================================================

    private static void validateContext(
            UUID installationId,
            int keyVersion) {

        if (installationId == null

                || installationId.equals(
                    new UUID(0L, 0L)
                )

                || keyVersion != KEY_VERSION) {

            throw new IllegalArgumentException(
                "Identidad o version de clave TOTP incorrecta"
            );
        }
    }


    // =====================================================
    // 12. LIMPIEZA DE ARREGLOS
    // =====================================================

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(value, (byte) 0);
        }
    }


    // =====================================================
    // 13. VALIDACION INYECTABLE PARA PRUEBAS
    // =====================================================

    @FunctionalInterface
    interface PathCheck {

        void verify(Path path)
                throws IOException,
                       GeneralSecurityException;
    }


    @Override
    public String toString() {

        return "WindowsTotpKeyVault[PROTEGIDO]";
    }
}
