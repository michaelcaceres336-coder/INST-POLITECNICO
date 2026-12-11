
package pe.edu.institutopolitecnico.apppoli.core.security.totp;

import java.io.IOException;

import java.security.GeneralSecurityException;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

public final class TotpKeyIdentityService {

    // =====================================================
    // 1. CONFIGURACION
    // =====================================================

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final int INITIAL_KEY_VERSION = 1;

    private static final int KEY_LENGTH = 32;

    private static final UUID ZERO_UUID =
            new UUID(0L, 0L);

    private final TotpKeyProvider keyProvider;

    private final TotpKeyVerifierService verifierService;


    // =====================================================
    // 2. CONSTRUCTOR
    // =====================================================

    public TotpKeyIdentityService(
            TotpKeyProvider keyProvider,
            TotpKeyVerifierService verifierService) {

        this.keyProvider =
                Objects.requireNonNull(keyProvider);

        this.verifierService =
                Objects.requireNonNull(verifierService);
    }


    // =====================================================
    // 3. REGISTRAR IDENTIDAD INICIAL
    //
    // Uso exclusivo de mantenimiento autorizado.
    //
    // Nunca genera una clave nueva.
    // Nunca reemplaza una identidad existente.
    //
    // El llamador administra la transaccion.
    // Ante cualquier error debe efectuar rollback.
    // =====================================================

    public void registerInitial(
            Connection connection,
            UUID installationId)
            throws SQLException,
                   IOException,
                   GeneralSecurityException {

        Objects.requireNonNull(connection);

        requireInstallationId(installationId);

        requireWriteTransaction(connection);

        lockPendingInstallation(
                connection,
                installationId
        );

        verifyInitialPreconditions(connection);

        int version =
                keyProvider.currentKeyVersion();

        if (version != INITIAL_KEY_VERSION) {

            throw new GeneralSecurityException(
                "Version inicial de clave TOTP incorrecta"
            );
        }

        byte[] key = null;

        byte[] verifier = null;

        try {

            key = loadValidKey(
                    installationId,
                    version
            );

            verifier = verifierService.createVerifier(
                    installationId,
                    version,
                    key
            );

            insertIdentity(
                    connection,
                    installationId,
                    version,
                    verifier
            );

        } finally {

            clear(key);

            clear(verifier);
        }
    }


    // =====================================================
    // 4. RECUPERAR CLAVE VERIFICADA
    //
    // Puede utilizar una conexion de solo lectura.
    //
    // Nunca registra automaticamente identidades.
    //
    // Devuelve la misma clave que fue verificada.
    // El llamador debe limpiar el arreglo despues del uso.
    // =====================================================

    public byte[] loadVerifiedKey(
            Connection connection,
            UUID installationId,
            int keyVersion)
            throws SQLException,
                   IOException,
                   GeneralSecurityException {

        Objects.requireNonNull(connection);

        requireInstallationId(installationId);

        requireKeyVersion(keyVersion);

        byte[] storedVerifier = null;

        byte[] key = null;

        boolean success = false;

        try {

            try (var statement =
                    connection.prepareStatement("""
                        SELECT
                            k.esquema_verificador,
                            k.verificador

                        FROM seguridad.tb_clave_totp k

                        JOIN core.tb_instalacion i
                          ON i.uuid_instalacion =
                             k.uuid_instalacion

                        WHERE k.version_clave = ?

                          AND i.id = 1

                          AND i.uuid_instalacion = ?
                        """)) {

                statement.setQueryTimeout(
                        QUERY_TIMEOUT_SECONDS
                );

                statement.setInt(1, keyVersion);

                statement.setObject(2, installationId);

                try (var result =
                        statement.executeQuery()) {

                    if (!result.next()) {

                        throw new GeneralSecurityException(
                            "Identidad criptografica TOTP no registrada"
                        );
                    }

                    String scheme =
                            result.getString(1);

                    storedVerifier =
                            result.getBytes(2);

                    if (!TotpKeyVerifierService.SCHEME
                            .equals(scheme)) {

                        throw new GeneralSecurityException(
                            "Esquema de verificacion TOTP no admitido"
                        );
                    }

                    if (storedVerifier == null

                            || storedVerifier.length !=
                                TotpKeyVerifierService
                                    .VERIFIER_LENGTH) {

                        throw new GeneralSecurityException(
                            "Verificador TOTP persistido incorrecto"
                        );
                    }

                    if (result.next()) {

                        throw new SQLException(
                            "Identidad criptografica duplicada"
                        );
                    }
                }
            }

            key = loadValidKey(
                    installationId,
                    keyVersion
            );

            if (!verifierService.matches(
                    installationId,
                    keyVersion,
                    key,
                    storedVerifier)) {

                throw new GeneralSecurityException(
                    "La clave TOTP no coincide con la identidad registrada"
                );
            }

            success = true;

            return key;

        } finally {

            clear(storedVerifier);

            if (!success) {

                clear(key);
            }
        }
    }


    // =====================================================
    // 5. RECUPERAR CLAVE CON LONGITUD VALIDA
    // =====================================================

    private byte[] loadValidKey(
            UUID installationId,
            int keyVersion)
            throws IOException,
                   GeneralSecurityException {

        byte[] key = keyProvider.loadKey(
                installationId,
                keyVersion
        );

        if (key == null || key.length != KEY_LENGTH) {

            clear(key);

            throw new GeneralSecurityException(
                "Clave criptografica TOTP incorrecta"
            );
        }

        return key;
    }


    // =====================================================
    // 6. EXIGIR TRANSACCION DE ESCRITURA
    // =====================================================

    private static void requireWriteTransaction(
            Connection connection)
            throws SQLException {

        if (connection.isReadOnly()

                || connection.getAutoCommit()

                || connection.getTransactionIsolation()
                    != Connection.TRANSACTION_READ_COMMITTED) {

            throw new SQLException(
                "Se requiere transaccion de escritura READ COMMITTED"
            );
        }
    }


    // =====================================================
    // 7. BLOQUEAR INSTALACION PENDIENTE
    // =====================================================

    private static void lockPendingInstallation(
            Connection connection,
            UUID expectedInstallation)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT
                        uuid_instalacion,
                        estado

                    FROM core.tb_instalacion

                    WHERE id = 1

                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Instalacion no disponible"
                    );
                }

                UUID actualInstallation =
                        result.getObject(1, UUID.class);

                if (!expectedInstallation.equals(
                        actualInstallation)) {

                    throw new IllegalStateException(
                        "Identidad de instalacion incorrecta"
                    );
                }

                if (!"PENDIENTE_CONFIGURACION".equals(
                        result.getString(2))) {

                    throw new IllegalStateException(
                        "La instalacion no admite registro inicial de claves"
                    );
                }

                if (result.next()) {

                    throw new SQLException(
                        "Resultado de instalacion inesperado"
                    );
                }
            }
        }
    }


    // =====================================================
    // 8. VERIFICAR CONDICIONES INICIALES
    //
    // No se permite registrar la primera identidad
    // si existe cualquier identidad anterior o autenticador.
    // =====================================================

    private static void verifyInitialPreconditions(
            Connection connection)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT EXISTS (
                        SELECT 1
                        FROM seguridad.tb_clave_totp
                    ),

                    EXISTS (
                        SELECT 1
                        FROM seguridad.tb_autenticador_totp
                    )
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "Condiciones criptograficas no verificadas"
                    );
                }

                boolean existingKeys =
                        result.getBoolean(1);

                if (result.wasNull()) {

                    throw new SQLException(
                        "Estado de identidades incorrecto"
                    );
                }

                boolean existingAuthenticators =
                        result.getBoolean(2);

                if (result.wasNull() || result.next()) {

                    throw new SQLException(
                        "Estado de autenticadores incorrecto"
                    );
                }

                if (existingKeys) {

                    throw new IllegalStateException(
                        "Ya existen identidades criptograficas registradas"
                    );
                }

                if (existingAuthenticators) {

                    throw new IllegalStateException(
                        "Existen autenticadores TOTP anteriores"
                    );
                }
            }
        }
    }


    // =====================================================
    // 9. INSERTAR IDENTIDAD
    //
    // PostgreSQL genera la fecha y el usuario de BD.
    // No existe UPDATE ni DELETE en este servicio.
    // =====================================================

    private static void insertIdentity(
            Connection connection,
            UUID installationId,
            int keyVersion,
            byte[] verifier)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_clave_totp (

                        version_clave,

                        uuid_instalacion,

                        esquema_verificador,

                        verificador
                    )

                    VALUES (?, ?, ?, ?)

                    ON CONFLICT (version_clave)

                    DO NOTHING
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setInt(1, keyVersion);

            statement.setObject(2, installationId);

            statement.setString(
                    3,
                    TotpKeyVerifierService.SCHEME
            );

            statement.setBytes(4, verifier);

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "No se pudo registrar la identidad criptografica"
                );
            }
        }
    }


    // =====================================================
    // 10. VALIDAR CONTEXTO
    // =====================================================

    private static void requireInstallationId(
            UUID installationId) {

        if (installationId == null

                || ZERO_UUID.equals(installationId)) {

            throw new IllegalArgumentException(
                "Identificador de instalacion incorrecto"
            );
        }
    }

    private static void requireKeyVersion(
            int keyVersion) {

        if (keyVersion <= 0) {

            throw new IllegalArgumentException(
                "Version de clave incorrecta"
            );
        }
    }


    // =====================================================
    // 11. LIMPIEZA DE MEMORIA
    // =====================================================

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(value, (byte) 0);
        }
    }


    @Override
    public String toString() {

        return "TotpKeyIdentityService[PROTEGIDO]";
    }
}
