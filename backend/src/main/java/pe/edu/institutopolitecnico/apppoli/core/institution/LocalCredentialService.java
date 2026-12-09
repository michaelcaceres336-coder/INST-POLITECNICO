
package pe.edu.institutopolitecnico.apppoli.core.institution;

import pe.edu.institutopolitecnico.apppoli.core.security.local.LocalPasswordService;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Objects;
import java.util.UUID;

final class LocalCredentialService {

    private final LocalPasswordService passwordService;

    LocalCredentialService(
            LocalPasswordService passwordService) {

        this.passwordService =
                Objects.requireNonNull(passwordService);
    }

    // =====================================================
    // 1. REGISTRAR CREDENCIAL LOCAL INICIAL
    // =====================================================

    void stageInitial(
            Connection connection,
            UUID expectedInstallation,
            long userId,
            String passwordHash)
            throws SQLException {

        Objects.requireNonNull(connection);
        Objects.requireNonNull(expectedInstallation);

        if (userId <= 0) {

            throw new IllegalArgumentException(
                "Identificador de usuario incorrecto"
            );
        }

        if (!passwordService.isSupportedHash(
                passwordHash)) {

            throw new IllegalArgumentException(
                "Hash de contrasena no admitido"
            );
        }

        requireWriteTransaction(connection);

        lockInstallation(
            connection,
            expectedInstallation
        );

        lockPendingUser(
            connection,
            userId
        );

        insertCredential(
            connection,
            userId,
            passwordHash
        );
    }

    // =====================================================
    // 2. EXIGIR TRANSACCION DE ESCRITURA
    // =====================================================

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

    // =====================================================
    // 3. BLOQUEAR Y VALIDAR INSTALACION
    // =====================================================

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

            statement.setQueryTimeout(5);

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

                if (!"PENDIENTE_CONFIGURACION"
                        .equals(result.getString(2))) {

                    throw new IllegalStateException(
                        "Instalacion no admite configuracion inicial"
                    );
                }
            }
        }
    }

    // =====================================================
    // 4. BLOQUEAR USUARIO PENDIENTE
    // =====================================================

    private void lockPendingUser(
            Connection connection,
            long userId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT habilitado
                    FROM seguridad.tb_usuario
                    WHERE id = ?
                    FOR UPDATE
                    """)) {

            statement.setQueryTimeout(5);

            statement.setLong(
                1,
                userId
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new IllegalStateException(
                        "Usuario no encontrado"
                    );
                }

                boolean enabled =
                        result.getBoolean(1);

                if (result.wasNull() || enabled) {

                    throw new IllegalStateException(
                        "El usuario debe estar pendiente de activacion"
                    );
                }
            }
        }
    }

    // =====================================================
    // 5. REGISTRAR HASH DE CONTRASENA
    // =====================================================

    private void insertCredential(
            Connection connection,
            long userId,
            String passwordHash)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_credencial_local (

                        usuario_id,

                        contrasena_hash,

                        estado
                    )

                    VALUES (

                        ?,

                        ?,

                        'PENDIENTE_ACTIVACION'
                    )

                    ON CONFLICT (usuario_id)
                    DO NOTHING
                    """)) {

            statement.setQueryTimeout(5);

            statement.setLong(
                1,
                userId
            );

            statement.setString(
                2,
                passwordHash
            );

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "El usuario ya tiene una credencial local"
                );
            }
        }
    }
}
