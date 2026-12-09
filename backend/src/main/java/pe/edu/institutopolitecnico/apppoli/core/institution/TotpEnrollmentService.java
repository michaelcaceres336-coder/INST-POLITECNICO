package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpKeyProvider;
import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpSecretCryptoService;
import pe.edu.institutopolitecnico.apppoli.core.security.totp.TotpService;

import java.io.IOException;

import java.security.GeneralSecurityException;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;

import java.time.Duration;
import java.time.Instant;

import java.util.Arrays;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.UUID;

final class TotpEnrollmentService {

    private static final int QUERY_TIMEOUT_SECONDS = 5;

    private static final Duration MAX_ENROLLMENT_AGE =
            Duration.ofMinutes(10);

    private static final String PENDING_INSTALLATION_STATE =
            "PENDIENTE_CONFIGURACION";

    private static final String PENDING_CREDENTIAL_STATE =
            "PENDIENTE_ACTIVACION";

    private static final String PENDING_AUTHENTICATOR_STATE =
            "PENDIENTE_CONFIRMACION";

    private final TotpService totpService;

    private final TotpSecretCryptoService cryptoService;

    private final TotpKeyProvider keyProvider;

    TotpEnrollmentService(
            TotpService totpService,
            TotpSecretCryptoService cryptoService,
            TotpKeyProvider keyProvider) {

        this.totpService =
                Objects.requireNonNull(totpService);

        this.cryptoService =
                Objects.requireNonNull(cryptoService);

        this.keyProvider =
                Objects.requireNonNull(keyProvider);
    }

    /** Requires a caller-owned write transaction and consumes the supplied secret. */
    void stageInitial(
            Connection connection,
            UUID expectedInstallation,
            long userId,
            UUID authenticatorId,
            byte[] secret)
            throws SQLException, IOException, GeneralSecurityException {

        byte[] key = null;
        byte[] nonce = null;
        byte[] ciphertext = null;

        try {

            Objects.requireNonNull(connection);
            Objects.requireNonNull(expectedInstallation);
            Objects.requireNonNull(authenticatorId);

            requireUserId(userId);
            requireSecret(secret);
            requireWriteTransaction(connection);

            lockInstallation(
                    connection,
                    expectedInstallation
            );

            lockInitialAdministrator(
                    connection,
                    userId
            );

            lockPendingCredential(
                    connection,
                    userId
            );

            rejectExistingAuthenticator(
                    connection,
                    userId
            );

            int keyVersion =
                    keyProvider.currentKeyVersion();

            if (keyVersion <= 0) {

                throw new IllegalStateException(
                    "Version de clave TOTP incorrecta"
                );
            }

            key = keyProvider.loadKey(
                    expectedInstallation,
                    keyVersion
            );

            var context =
                    new TotpSecretCryptoService.Context(
                        expectedInstallation,
                        authenticatorId,
                        userId,
                        keyVersion
                    );

            var encrypted =
                    cryptoService.encrypt(
                        context,
                        key,
                        secret
                    );

            nonce = encrypted.nonce();
            ciphertext = encrypted.ciphertext();

            insertPendingAuthenticator(
                    connection,
                    authenticatorId,
                    userId,
                    keyVersion,
                    nonce,
                    ciphertext
            );

        } finally {

            clear(secret);
            clear(key);
            clear(nonce);
            clear(ciphertext);
        }
    }

    /** Confirms a pending authenticator without committing the caller's transaction. */
    void confirmInitial(
            Connection connection,
            UUID expectedInstallation,
            long userId,
            UUID authenticatorId,
            String presentedCode)
            throws SQLException, IOException, GeneralSecurityException {

        byte[] key = null;
        byte[] nonce = null;
        byte[] ciphertext = null;
        byte[] secret = null;

        try {

            Objects.requireNonNull(connection);
            Objects.requireNonNull(expectedInstallation);
            Objects.requireNonNull(authenticatorId);

            requireUserId(userId);
            requireWriteTransaction(connection);

            lockInstallation(
                    connection,
                    expectedInstallation
            );

            lockInitialAdministrator(
                    connection,
                    userId
            );

            lockPendingCredential(
                    connection,
                    userId
            );

            PendingAuthenticator pending =
                    lockPendingAuthenticator(
                        connection,
                        userId,
                        authenticatorId
                    );

            int keyVersion = pending.keyVersion();

            nonce = pending.nonce();
            ciphertext = pending.ciphertext();

            key = keyProvider.loadKey(
                    expectedInstallation,
                    keyVersion
            );

            var encrypted =
                    new TotpSecretCryptoService.EncryptedSecret(
                        nonce,
                        ciphertext
                    );

            var context =
                    new TotpSecretCryptoService.Context(
                        expectedInstallation,
                        authenticatorId,
                        userId,
                        keyVersion
                    );

            secret = cryptoService.decrypt(
                    context,
                    key,
                    encrypted
            );

            OptionalLong acceptedInterval =
                    totpService.verify(
                        secret,
                        presentedCode,
                        pending.serverNow(),
                        pending.lastUsedInterval()
                    );

            if (acceptedInterval.isEmpty()) {

                throw new IllegalStateException(
                    "Codigo TOTP invalido o reutilizado"
                );
            }

            activateAuthenticator(
                    connection,
                    userId,
                    authenticatorId,
                    acceptedInterval.getAsLong()
            );

        } finally {

            clear(key);
            clear(nonce);
            clear(ciphertext);
            clear(secret);
        }
    }

    private void requireWriteTransaction(
            Connection connection)
            throws SQLException {

        if (connection.isReadOnly()
                || connection.getAutoCommit()) {

            throw new SQLException(
                "Se requiere transaccion de escritura"
            );
        }
    }

    private void lockInstallation(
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
                        "Instalacion no encontrada"
                    );
                }

                UUID actualInstallation =
                        result.getObject(
                            1,
                            UUID.class
                        );

                if (!expectedInstallation.equals(
                        actualInstallation)) {

                    throw new IllegalStateException(
                        "Identidad de instalacion incorrecta"
                    );
                }

                if (!PENDING_INSTALLATION_STATE.equals(
                        result.getString(2))) {

                    throw new IllegalStateException(
                        "Instalacion no admite configuracion inicial"
                    );
                }
            }
        }
    }

    private void lockInitialAdministrator(
            Connection connection,
            long userId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT u.habilitado
                    FROM core.tb_administrador_inicial ai
                    JOIN seguridad.tb_usuario u
                        ON u.id = ai.usuario_id
                    WHERE ai.id = 1
                        AND ai.usuario_id = ?
                    FOR UPDATE OF ai, u
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, userId);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "El usuario no corresponde al administrador inicial"
                    );
                }

                boolean enabled =
                        result.getBoolean(1);

                if (result.wasNull() || enabled) {

                    throw new IllegalStateException(
                        "El administrador inicial debe permanecer deshabilitado"
                    );
                }
            }
        }
    }

    private void lockPendingCredential(
            Connection connection,
            long userId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT estado
                    FROM seguridad.tb_credencial_local
                    WHERE usuario_id = ?
                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, userId);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Credencial local no encontrada"
                    );
                }

                if (!PENDING_CREDENTIAL_STATE.equals(
                        result.getString(1))) {

                    throw new IllegalStateException(
                        "La credencial local no esta pendiente de activacion"
                    );
                }
            }
        }
    }

    private void rejectExistingAuthenticator(
            Connection connection,
            long userId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT id
                    FROM seguridad.tb_autenticador_totp
                    WHERE usuario_id = ?
                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, userId);

            try (var result =
                    statement.executeQuery()) {

                if (result.next()) {

                    throw new IllegalStateException(
                        "El usuario ya tiene un autenticador TOTP registrado"
                    );
                }
            }
        }
    }

    private void insertPendingAuthenticator(
            Connection connection,
            UUID authenticatorId,
            long userId,
            int keyVersion,
            byte[] nonce,
            byte[] ciphertext)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_autenticador_totp (
                        id,
                        usuario_id,
                        secreto_cifrado,
                        nonce,
                        version_clave,
                        algoritmo,
                        digitos,
                        periodo_segundos,
                        estado
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setObject(1, authenticatorId);
            statement.setLong(2, userId);
            statement.setBytes(3, ciphertext);
            statement.setBytes(4, nonce);
            statement.setInt(5, keyVersion);
            statement.setString(6, "SHA1");
            statement.setShort(
                    7,
                    (short) TotpService.DIGITS
            );
            statement.setShort(
                    8,
                    (short) TotpService.PERIOD_SECONDS
            );
            statement.setString(
                    9,
                    PENDING_AUTHENTICATOR_STATE
            );

            if (statement.executeUpdate() != 1) {

                throw new SQLException(
                    "No se pudo registrar el autenticador TOTP"
                );
            }
        }
    }

    private PendingAuthenticator lockPendingAuthenticator(
            Connection connection,
            long userId,
            UUID authenticatorId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT
                        secreto_cifrado,
                        nonce,
                        version_clave,
                        estado,
                        creado_en,
                        vence_confirmacion_en,
                        ultimo_intervalo_utilizado,
                        clock_timestamp()
                    FROM seguridad.tb_autenticador_totp
                    WHERE id = ?
                        AND usuario_id = ?
                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setObject(1, authenticatorId);
            statement.setLong(2, userId);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "El autenticador no corresponde al usuario"
                    );
                }

                if (!PENDING_AUTHENTICATOR_STATE.equals(
                        result.getString(4))) {

                    throw new IllegalStateException(
                        "El autenticador no esta pendiente de confirmacion"
                    );
                }

                Timestamp createdAt =
                        result.getTimestamp(5);

                Timestamp expiresAt =
                        result.getTimestamp(6);

                Timestamp serverNow =
                        result.getTimestamp(8);

                if (createdAt == null
                        || expiresAt == null
                        || serverNow == null) {

                    throw new IllegalStateException(
                        "Fechas de vinculacion TOTP incorrectas"
                    );
                }

                Instant created =
                        createdAt.toInstant();

                Instant expires =
                        expiresAt.toInstant();

                Instant now =
                        serverNow.toInstant();

                if (created.isAfter(now)
                        || !expires.isAfter(created)
                        || expires.isAfter(
                            created.plus(MAX_ENROLLMENT_AGE)
                        )
                        || !expires.isAfter(now)) {

                    throw new IllegalStateException(
                        "La vinculacion TOTP vencio o es invalida"
                    );
                }

                int keyVersion =
                        result.getInt(3);

                if (result.wasNull()
                        || keyVersion <= 0) {

                    throw new IllegalStateException(
                        "Version de clave TOTP incorrecta"
                    );
                }

                long lastUsed =
                        result.getLong(7);

                Long lastUsedInterval =
                        result.wasNull()
                            ? null
                            : lastUsed;

                byte[] ciphertext = result.getBytes(1);
                byte[] nonce = result.getBytes(2);

                try {

                    if (ciphertext == null || nonce == null) {

                        throw new IllegalStateException(
                            "Secreto TOTP cifrado incompleto"
                        );
                    }

                    return new PendingAuthenticator(
                            ciphertext,
                            nonce,
                            keyVersion,
                            now,
                            lastUsedInterval
                    );

                } finally {

                    clear(ciphertext);
                    clear(nonce);
                }
            }
        }
    }

    private void activateAuthenticator(
            Connection connection,
            long userId,
            UUID authenticatorId,
            long acceptedInterval)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    WITH server_time AS MATERIALIZED (
                        SELECT clock_timestamp() AS confirmed_at
                    )
                    UPDATE seguridad.tb_autenticador_totp
                    SET
                        estado = 'ACTIVO',
                        confirmado_en = server_time.confirmed_at,
                        actualizado_en = server_time.confirmed_at,
                        ultimo_intervalo_utilizado = ?
                    FROM server_time
                    WHERE id = ?
                        AND usuario_id = ?
                        AND estado = 'PENDIENTE_CONFIRMACION'
                        AND vence_confirmacion_en > server_time.confirmed_at
                    """)) {

            statement.setQueryTimeout(
                    QUERY_TIMEOUT_SECONDS
            );

            statement.setLong(1, acceptedInterval);
            statement.setObject(2, authenticatorId);
            statement.setLong(3, userId);

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "El autenticador ya fue confirmado o su vinculacion vencio"
                );
            }
        }
    }

    private static void requireUserId(long userId) {

        if (userId <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }
    }

    private static void requireSecret(byte[] secret) {

        if (secret == null
                || secret.length != TotpService.SECRET_LENGTH) {

            throw new IllegalArgumentException(
                "Secreto TOTP incorrecto"
            );
        }
    }

    private static void clear(byte[] value) {

        if (value != null) {

            Arrays.fill(value, (byte) 0);
        }
    }

    private record PendingAuthenticator(
            byte[] ciphertext,
            byte[] nonce,
            int keyVersion,
            Instant serverNow,
            Long lastUsedInterval) {

        private PendingAuthenticator {

            ciphertext = ciphertext.clone();
            nonce = nonce.clone();
        }
    }
}
