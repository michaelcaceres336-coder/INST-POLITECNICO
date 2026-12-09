
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@EnabledOnOs(OS.WINDOWS)
class WindowsTotpKeyVaultTests {

    @TempDir
    Path temporaryDirectory;

    private final UUID installationId =
            UUID.randomUUID();

    private final WindowsTotpKeyProtectionService protection =
            new WindowsTotpKeyProtectionService();

    private Path directory;

    private Path markerFile;

    private Path keyFile;

    private WindowsTotpKeyVault vault;


    // =====================================================
    // PREPARACION
    // =====================================================

    @BeforeEach
    void prepare() throws Exception {

        directory =
                Files.createDirectory(
                    temporaryDirectory.resolve("totp")
                );

        markerFile =
                directory.resolve(
                    "totp-key-v1.marker"
                );

        keyFile =
                directory.resolve(
                    "totp-key-v1.protected"
                );

        vault = newTestVault();
    }

    private WindowsTotpKeyVault newTestVault() {

        return new WindowsTotpKeyVault(

            directory,

            protection,

            path -> {},

            path -> {}
        );
    }


    // =====================================================
    // 1. PERSISTENCIA DE LA MISMA CLAVE
    // =====================================================

    @Test
    void initializeAndRecoverSameKey()
            throws Exception {

        vault.initializeNew(installationId);

        assertTrue(Files.isRegularFile(markerFile));

        assertTrue(Files.isRegularFile(keyFile));

        byte[] first = null;

        byte[] recovered = null;

        byte[] secret = null;

        byte[] decrypted = null;

        try {

            first = vault.loadKey(

                installationId,

                1
            );

            var secondVault = newTestVault();

            recovered = secondVault.loadKey(

                installationId,

                1
            );

            assertEquals(32, first.length);

            assertTrue(

                MessageDigest.isEqual(
                    first,
                    recovered
                )
            );

            // Comprobar compatibilidad con el motor
            // AES-GCM de secretos TOTP existente.

            var totp = new TotpService();

            var crypto =
                    new TotpSecretCryptoService();

            secret = totp.generateSecret();

            var context =
                    new TotpSecretCryptoService.Context(

                        installationId,

                        UUID.randomUUID(),

                        10L,

                        1
                    );

            var encrypted = crypto.encrypt(

                context,

                first,

                secret
            );

            decrypted = crypto.decrypt(

                context,

                recovered,

                encrypted
            );

            assertArrayEquals(
                secret,
                decrypted
            );

        } finally {

            clear(first);

            clear(recovered);

            clear(secret);

            clear(decrypted);
        }
    }


    // =====================================================
    // 2. IMPEDIR SEGUNDA INICIALIZACION
    // =====================================================

    @Test
    void rejectSecondInitialization()
            throws Exception {

        vault.initializeNew(installationId);

        byte[] originalKey =
                Files.readAllBytes(keyFile);

        byte[] originalMarker =
                Files.readAllBytes(markerFile);

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.initializeNew(
                installationId
            )
        );

        assertArrayEquals(

            originalKey,

            Files.readAllBytes(keyFile)
        );

        assertArrayEquals(

            originalMarker,

            Files.readAllBytes(markerFile)
        );
    }


    // =====================================================
    // 3. NO GENERAR CLAVE DURANTE LA LECTURA
    // =====================================================

    @Test
    void neverInitializeAutomatically() {

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );

        assertFalse(Files.exists(markerFile));

        assertFalse(Files.exists(keyFile));
    }


    // =====================================================
    // 4. CLAVE PERDIDA CON MARCA EXISTENTE
    // =====================================================

    @Test
    void rejectMissingKey()
            throws Exception {

        vault.initializeNew(installationId);

        Files.delete(keyFile);

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.initializeNew(
                installationId
            )
        );

        assertTrue(Files.exists(markerFile));

        assertFalse(Files.exists(keyFile));
    }


    // =====================================================
    // 5. MARCA PERDIDA CON CLAVE EXISTENTE
    // =====================================================

    @Test
    void rejectMissingMarker()
            throws Exception {

        vault.initializeNew(installationId);

        Files.delete(markerFile);

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.initializeNew(
                installationId
            )
        );

        assertTrue(Files.exists(keyFile));

        assertFalse(Files.exists(markerFile));
    }


    // =====================================================
    // 6. IDENTIDAD DE INSTALACION INCORRECTA
    // =====================================================

    @Test
    void rejectDifferentInstallation()
            throws Exception {

        vault.initializeNew(installationId);

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                UUID.randomUUID(),

                1
            )
        );
    }


    // =====================================================
    // 7. VERSION DE CLAVE NO DISPONIBLE
    // =====================================================

    @Test
    void rejectUnsupportedKeyVersion()
            throws Exception {

        vault.initializeNew(installationId);

        for (int version : new int[] {

            -1,

            0,

            2
        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> vault.loadKey(

                    installationId,

                    version
                )
            );
        }
    }


    // =====================================================
    // 8. DETECTAR SUSTITUCION DEL ARCHIVO DE CLAVE
    // =====================================================

    @Test
    void rejectReplacedProtectedKey()
            throws Exception {

        vault.initializeNew(installationId);

        byte[] anotherProtectedKey =
                protection.generateProtectedKey(

                    installationId,

                    1
                );

        try {

            Files.write(

                keyFile,

                anotherProtectedKey,

                StandardOpenOption.WRITE,

                StandardOpenOption.TRUNCATE_EXISTING
            );

            assertThrows(

                GeneralSecurityException.class,

                () -> vault.loadKey(

                    installationId,

                    1
                )
            );

        } finally {

            clear(anotherProtectedKey);
        }
    }


    // =====================================================
    // 9. DETECTAR MARCA ALTERADA
    // =====================================================

    @Test
    void rejectCorruptedMarker()
            throws Exception {

        vault.initializeNew(installationId);

        byte[] marker =
                Files.readAllBytes(markerFile);

        marker[0] ^= 1;

        Files.write(

            markerFile,

            marker,

            StandardOpenOption.WRITE,

            StandardOpenOption.TRUNCATE_EXISTING
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );
    }


    // =====================================================
    // 10. RECHAZAR ARCHIVOS DEMASIADO GRANDES
    // =====================================================

    @Test
    void rejectOversizedProtectedFile()
            throws Exception {

        vault.initializeNew(installationId);

        Files.write(

            keyFile,

            new byte[4097],

            StandardOpenOption.WRITE,

            StandardOpenOption.TRUNCATE_EXISTING
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );
    }


    // =====================================================
    // 11. RECHAZAR DIRECTORIO NO AUTORIZADO
    // =====================================================

    @Test
    void rejectUnsafeDirectory() {

        var unsafeVault =
                new WindowsTotpKeyVault(

                    directory,

                    protection,

                    path -> {

                        throw new GeneralSecurityException(
                            "Directorio ficticio no autorizado"
                        );
                    },

                    path -> {}
                );

        assertThrows(

            GeneralSecurityException.class,

            () -> unsafeVault.initializeNew(
                installationId
            )
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> unsafeVault.loadKey(

                installationId,

                1
            )
        );

        assertFalse(Files.exists(markerFile));

        assertFalse(Files.exists(keyFile));
    }


    // =====================================================
    // 12. RECHAZAR ARCHIVO NO AUTORIZADO
    // =====================================================

    @Test
    void rejectUnsafeFile()
            throws Exception {

        vault.initializeNew(installationId);

        var unsafeVault =
                new WindowsTotpKeyVault(

                    directory,

                    protection,

                    path -> {},

                    path -> {

                        throw new GeneralSecurityException(
                            "Permisos ficticios no autorizados"
                        );
                    }
                );

        assertThrows(

            GeneralSecurityException.class,

            () -> unsafeVault.loadKey(

                installationId,

                1
            )
        );

        assertTrue(Files.exists(markerFile));

        assertTrue(Files.exists(keyFile));
    }


    // =====================================================
    // 13. IMPEDIR REINTENTO TRAS FALLO PARCIAL
    // =====================================================

    @Test
    void preserveMarkerAfterPartialInitialization()
            throws Exception {

        var failingVault =
                new WindowsTotpKeyVault(

                    directory,

                    protection,

                    path -> {},

                    path -> {

                        if (path.equals(keyFile)) {

                            throw new GeneralSecurityException(
                                "Fallo ficticio del archivo de clave"
                            );
                        }
                    }
                );

        assertThrows(

            GeneralSecurityException.class,

            () -> failingVault.initializeNew(
                installationId
            )
        );

        // La marca queda como evidencia de una
        // inicializacion parcial.

        assertTrue(Files.exists(markerFile));

        assertTrue(Files.exists(keyFile));

        assertEquals(
            0L,
            Files.size(keyFile)
        );

        // No permite generar otra clave.

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.initializeNew(
                installationId
            )
        );

        assertThrows(

            GeneralSecurityException.class,

            () -> vault.loadKey(

                installationId,

                1
            )
        );
    }


    // =====================================================
    // LIMPIEZA DE SECRETOS
    // =====================================================

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(value, (byte) 0);
        }
    }
}
