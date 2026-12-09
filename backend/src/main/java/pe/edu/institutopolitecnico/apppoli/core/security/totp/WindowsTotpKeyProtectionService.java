
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinCrypt;

import java.nio.charset.StandardCharsets;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.UUID;

public final class WindowsTotpKeyProtectionService {

    // =====================================================
    // 1. PARAMETROS DE SEGURIDAD
    // =====================================================

    public static final int KEY_LENGTH = 32;

    public static final int MAX_PROTECTED_LENGTH = 4096;

    private static final String DOMAIN =
            "APP_POLI:TOTP:KEY:DPAPI:v1:";

    private final SecureRandom random =
            new SecureRandom();


    // =====================================================
    // 2. GENERAR NUEVA CLAVE AES PROTEGIDA
    //
    // Devuelve exclusivamente los bytes protegidos.
    // La clave original nunca sale de este metodo.
    // =====================================================

    public byte[] generateProtectedKey(
            UUID installationId,
            int keyVersion)
            throws GeneralSecurityException {

        validateContext(
            installationId,
            keyVersion
        );

        requireWindows();

        byte[] key = new byte[KEY_LENGTH];

        byte[] entropy = buildEntropy(
            installationId,
            keyVersion
        );

        try {

            random.nextBytes(key);

            byte[] protectedKey =
                    Crypt32Util.cryptProtectData(

                        key,

                        entropy,

                        WinCrypt.CRYPTPROTECT_UI_FORBIDDEN,

                        "APP_POLI TOTP",

                        null
                    );

            if (!isValidProtectedLength(
                    protectedKey)) {

                if (protectedKey != null) {

                    Arrays.fill(
                        protectedKey,
                        (byte) 0
                    );
                }

                throw new GeneralSecurityException(
                    "Resultado DPAPI incorrecto"
                );
            }

            return protectedKey;

        } catch (Win32Exception exception) {

            throw new GeneralSecurityException(
                "No se pudo proteger la clave TOTP",
                exception
            );

        } finally {

            Arrays.fill(
                key,
                (byte) 0
            );

            Arrays.fill(
                entropy,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 3. RECUPERAR CLAVE AES EXISTENTE
    //
    // El componente que recibe la clave debe limpiar
    // el arreglo despues de utilizarlo.
    // =====================================================

    public byte[] unprotect(
            UUID installationId,
            int keyVersion,
            byte[] protectedKey)
            throws GeneralSecurityException {

        validateContext(
            installationId,
            keyVersion
        );

        if (!isValidProtectedLength(
                protectedKey)) {

            throw new IllegalArgumentException(
                "Formato de clave protegida incorrecto"
            );
        }

        requireWindows();

        byte[] encryptedCopy =
                protectedKey.clone();

        byte[] entropy = buildEntropy(
            installationId,
            keyVersion
        );

        try {

            byte[] key =
                    Crypt32Util.cryptUnprotectData(

                        encryptedCopy,

                        entropy,

                        WinCrypt.CRYPTPROTECT_UI_FORBIDDEN,

                        null
                    );

            if (key == null
                    || key.length != KEY_LENGTH) {

                if (key != null) {

                    Arrays.fill(
                        key,
                        (byte) 0
                    );
                }

                throw new GeneralSecurityException(
                    "Longitud de clave AES incorrecta"
                );
            }

            return key;

        } catch (Win32Exception exception) {

            throw new GeneralSecurityException(
                "No se pudo recuperar la clave TOTP",
                exception
            );

        } finally {

            Arrays.fill(
                encryptedCopy,
                (byte) 0
            );

            Arrays.fill(
                entropy,
                (byte) 0
            );
        }
    }


    // =====================================================
    // 4. VINCULAR PROTECCION CON LA INSTALACION
    //    Y VERSION DE CLAVE
    // =====================================================

    private byte[] buildEntropy(
            UUID installationId,
            int keyVersion) {

        String context =

                DOMAIN

                + installationId

                + ":"

                + keyVersion;

        return context.getBytes(
            StandardCharsets.US_ASCII
        );
    }


    // =====================================================
    // 5. VALIDAR CONTEXTO
    // =====================================================

    private void validateContext(
            UUID installationId,
            int keyVersion) {

        if (installationId == null

                || installationId.equals(
                    new UUID(0L, 0L)
                )

                || keyVersion <= 0) {

            throw new IllegalArgumentException(
                "Contexto de clave TOTP incorrecto"
            );
        }
    }


    // =====================================================
    // 6. VALIDAR LONGITUD DEL CONTENEDOR DPAPI
    // =====================================================

    private boolean isValidProtectedLength(
            byte[] value) {

        return value != null

                && value.length > 0

                && value.length <=
                    MAX_PROTECTED_LENGTH;
    }


    // =====================================================
    // 7. RECHAZAR PLATAFORMAS NO COMPATIBLES
    // =====================================================

    private void requireWindows()
            throws GeneralSecurityException {

        if (!Platform.isWindows()) {

            throw new GeneralSecurityException(
                "Proteccion DPAPI disponible solo en Windows"
            );
        }
    }


    // =====================================================
    // 8. REPRESENTACION SEGURA
    // =====================================================

    @Override
    public String toString() {

        return "WindowsTotpKeyProtectionService[PROTEGIDO]";
    }
}
