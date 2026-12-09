
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.WinCrypt;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class WindowsTotpKeyProtectionServiceTests {

    private final WindowsTotpKeyProtectionService service =
            new WindowsTotpKeyProtectionService();

    private final UUID installationId =
            UUID.randomUUID();

    private static final int VERSION = 1;


    // =====================================================
    // 1. GENERAR Y RECUPERAR CLAVE AES
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void generateAndUnprotectKey()
            throws Exception {

        byte[] protectedKey =
                service.generateProtectedKey(
                    installationId,
                    VERSION
                );

        byte[] key = null;

        try {

            assertTrue(
                protectedKey.length > 32
            );

            key = service.unprotect(

                installationId,

                VERSION,

                protectedKey
            );

            assertEquals(
                32,
                key.length
            );

            assertFalse(

                MessageDigest.isEqual(
                    key,
                    new byte[32]
                )
            );

        } finally {

            clear(key);

            clear(protectedKey);
        }
    }


    // =====================================================
    // 2. PERSISTENCIA EN ARCHIVO TEMPORAL
    //
    // Una nueva instancia recupera la misma clave.
    // No utiliza la boveda real de APP_POLI.
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void recoverSameKeyFromPersistentFile(
            @TempDir Path directory)
            throws Exception {

        Path file =
                directory.resolve(
                    "totp-key-v1.protected"
                );

        byte[] protectedKey =
                service.generateProtectedKey(
                    installationId,
                    VERSION
                );

        byte[] first = null;

        byte[] recovered = null;

        byte[] stored = null;

        try {

            first = service.unprotect(

                installationId,

                VERSION,

                protectedKey
            );

            Files.write(

                file,

                protectedKey,

                StandardOpenOption.CREATE_NEW,

                StandardOpenOption.WRITE
            );

            var anotherInstance =
                    new WindowsTotpKeyProtectionService();

            stored =
                    Files.readAllBytes(file);

            recovered =
                    anotherInstance.unprotect(

                        installationId,

                        VERSION,

                        stored
                    );

            assertTrue(

                MessageDigest.isEqual(
                    first,
                    recovered
                )
            );

        } finally {

            clear(first);

            clear(recovered);

            clear(stored);

            clear(protectedKey);
        }
    }


    // =====================================================
    // 3. GENERAR CLAVES INDEPENDIENTES
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void generateIndependentKeys()
            throws Exception {

        byte[] firstProtected = null;

        byte[] secondProtected = null;

        byte[] first = null;

        byte[] second = null;

        try {

            firstProtected =
                    service.generateProtectedKey(
                        installationId,
                        VERSION
                    );

            secondProtected =
                    service.generateProtectedKey(
                        installationId,
                        VERSION
                    );

            first = service.unprotect(

                installationId,

                VERSION,

                firstProtected
            );

            second = service.unprotect(

                installationId,

                VERSION,

                secondProtected
            );

            assertFalse(

                MessageDigest.isEqual(
                    first,
                    second
                )
            );

        } finally {

            clear(first);

            clear(second);

            clear(firstProtected);

            clear(secondProtected);
        }
    }


    // =====================================================
    // 4. RECHAZAR OTRA INSTALACION
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void rejectDifferentInstallation()
            throws Exception {

        byte[] protectedKey =
                service.generateProtectedKey(
                    installationId,
                    VERSION
                );

        try {

            assertThrows(

                GeneralSecurityException.class,

                () -> service.unprotect(

                    UUID.randomUUID(),

                    VERSION,

                    protectedKey
                )
            );

        } finally {

            clear(protectedKey);
        }
    }


    // =====================================================
    // 5. RECHAZAR VERSION INCORRECTA
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void rejectDifferentKeyVersion()
            throws Exception {

        byte[] protectedKey =
                service.generateProtectedKey(
                    installationId,
                    VERSION
                );

        try {

            assertThrows(

                GeneralSecurityException.class,

                () -> service.unprotect(

                    installationId,

                    2,

                    protectedKey
                )
            );

        } finally {

            clear(protectedKey);
        }
    }


    // =====================================================
    // 6. RECHAZAR CONTENEDOR DPAPI INVALIDO
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void rejectInvalidDpapiBlob() {

        assertThrows(

            GeneralSecurityException.class,

            () -> service.unprotect(

                installationId,

                VERSION,

                new byte[32]
            )
        );
    }


    // =====================================================
    // 7. RECHAZAR CLAVE DESCIFRADA DE LONGITUD
    //    DIFERENTE A AES-256
    // =====================================================

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void rejectInvalidDecryptedKeyLength() {

        byte[] invalidKey =
                new byte[16];

        byte[] entropy =

                ("APP_POLI:TOTP:KEY:DPAPI:v1:"

                    + installationId

                    + ":"

                    + VERSION)

                .getBytes(
                    StandardCharsets.US_ASCII
                );

        byte[] protectedKey =
                Crypt32Util.cryptProtectData(

                    invalidKey,

                    entropy,

                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN,

                    "APP_POLI TOTP TEST",

                    null
                );

        try {

            assertThrows(

                GeneralSecurityException.class,

                () -> service.unprotect(

                    installationId,

                    VERSION,

                    protectedKey
                )
            );

        } finally {

            clear(invalidKey);

            clear(entropy);

            clear(protectedKey);
        }
    }


    // =====================================================
    // 8. RECHAZAR UUID INCORRECTO
    // =====================================================

    @Test
    void rejectInvalidInstallationId() {

        for (UUID invalid : new UUID[] {

                null,

                new UUID(0L, 0L)

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.generateProtectedKey(

                    invalid,

                    VERSION
                )
            );

            assertThrows(

                IllegalArgumentException.class,

                () -> service.unprotect(

                    invalid,

                    VERSION,

                    new byte[32]
                )
            );
        }
    }


    // =====================================================
    // 9. RECHAZAR VERSION INVALIDA
    // =====================================================

    @Test
    void rejectInvalidKeyVersion() {

        for (int version : new int[] {

                0,

                -1

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.generateProtectedKey(

                    installationId,

                    version
                )
            );

            assertThrows(

                IllegalArgumentException.class,

                () -> service.unprotect(

                    installationId,

                    version,

                    new byte[32]
                )
            );
        }
    }


    // =====================================================
    // 10. RECHAZAR CONTENEDORES INCORRECTOS
    // =====================================================

    @Test
    void rejectInvalidProtectedLengths() {

        for (byte[] invalid : new byte[][] {

                null,

                new byte[0],

                new byte[4097]

        }) {

            assertThrows(

                IllegalArgumentException.class,

                () -> service.unprotect(

                    installationId,

                    VERSION,

                    invalid
                )
            );
        }
    }


    // =====================================================
    // UTILIDAD DE LIMPIEZA
    // =====================================================

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(
                value,
                (byte) 0
            );
        }
    }
}
