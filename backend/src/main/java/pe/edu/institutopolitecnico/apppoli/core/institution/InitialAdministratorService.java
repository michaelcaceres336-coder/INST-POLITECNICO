
package pe.edu.institutopolitecnico.apppoli.core.institution;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Objects;
import java.util.UUID;

final class InitialAdministratorService {

    // =====================================================
    // 1. REGISTRAR ADMINISTRADOR INICIAL
    // =====================================================

    CreatedAdministrator createInitial(
            Connection connection,
            UUID expectedInstallation,
            InitialAdministratorData administrator,
            String operatorReference)
            throws SQLException {

        Objects.requireNonNull(connection);
        Objects.requireNonNull(expectedInstallation);
        Objects.requireNonNull(administrator);

        validateOperator(operatorReference);

        requireWriteTransaction(connection);

        lockInstallation(
                connection,
                expectedInstallation
        );

        verifyPreconditions(connection);

        long personId = insertPerson(
                connection,
                administrator
        );

        long userId = insertUser(
                connection,
                personId
        );

        insertAdministrator(
                connection,
                userId,
                administrator.correoInstitucional(),
                operatorReference
        );

        return new CreatedAdministrator(
                personId,
                userId
        );
    }

    // =====================================================
    // 2. VALIDAR REFERENCIA DEL OPERADOR
    // =====================================================

    private void validateOperator(
            String operatorReference) {

        if (operatorReference == null

                || !operatorReference.matches(
                    "[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}"
                )) {

            throw new IllegalArgumentException(
                "Referencia del operador incorrecta"
            );
        }
    }

    // =====================================================
    // 3. EXIGIR TRANSACCION DE ESCRITURA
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
    // 4. BLOQUEAR Y VALIDAR INSTALACION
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
                        "Instalacion no admite registro inicial"
                    );
                }
            }
        }
    }

    // =====================================================
    // 5. VALIDAR CONDICIONES PREVIAS
    // =====================================================


    private void verifyPreconditions(
            Connection connection)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    SELECT

                        EXISTS (
                            SELECT 1
                            FROM core.tb_institucion
                            WHERE id = 1
                        ),

                        (
                            NOT EXISTS (
                                SELECT 1
                                FROM core.tb_administrador_inicial
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM personas.tb_persona
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM seguridad.tb_usuario
                            )

                            AND NOT EXISTS (
                                SELECT 1
                                FROM seguridad.tb_credencial_local
                            )
                        )
                    """)) {

            statement.setQueryTimeout(5);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "Condiciones iniciales no verificadas"
                    );
                }

                if (!result.getBoolean(1)) {

                    throw new IllegalStateException(
                        "La institucion no esta registrada"
                    );
                }

                if (!result.getBoolean(2)) {

                    throw new IllegalStateException(
                        "Existen registros previos de identidad o seguridad"
                    );
                }
            }
        }
    }


    // =====================================================
    // 6. REGISTRAR PERSONA
    // =====================================================

    private long insertPerson(
            Connection connection,
            InitialAdministratorData administrator)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO personas.tb_persona (

                        tipo_documento,

                        nro_documento,

                        pais_emisor_documento,

                        nombres,

                        apellido_paterno,

                        apellido_materno
                    )

                    VALUES (?, ?, ?, ?, ?, ?)

                    RETURNING id
                    """)) {

            statement.setQueryTimeout(5);

            statement.setString(
                1,
                administrator.tipoDocumento()
            );

            statement.setString(
                2,
                administrator.nroDocumento()
            );

            statement.setString(
                3,
                administrator.paisEmisorDocumento()
            );

            statement.setString(
                4,
                administrator.nombres()
            );

            statement.setString(
                5,
                administrator.apellidoPaterno()
            );

            statement.setString(
                6,
                administrator.apellidoMaterno()
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "No se pudo registrar la persona"
                    );
                }

                long personId = result.getLong(1);

                if (result.wasNull() || personId <= 0) {

                    throw new SQLException(
                        "Identificador de persona incorrecto"
                    );
                }

                return personId;
            }
        }
    }

    // =====================================================
    // 7. CREAR USUARIO INTERNO DESHABILITADO
    // =====================================================

    private long insertUser(
            Connection connection,
            long personId)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO seguridad.tb_usuario (

                        persona_id,

                        habilitado
                    )

                    VALUES (?, FALSE)

                    RETURNING id
                    """)) {

            statement.setQueryTimeout(5);

            statement.setLong(
                1,
                personId
            );

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    throw new SQLException(
                        "No se pudo registrar el usuario"
                    );
                }

                long userId = result.getLong(1);

                if (result.wasNull() || userId <= 0) {

                    throw new SQLException(
                        "Identificador de usuario incorrecto"
                    );
                }

                return userId;
            }
        }
    }

    // =====================================================
    // 8. DESIGNAR ADMINISTRADOR INICIAL
    // =====================================================

    private void insertAdministrator(
            Connection connection,
            long userId,
            String institutionalEmail,
            String operatorReference)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO core.tb_administrador_inicial (

                        id,

                        usuario_id,

                        correo_institucional_declarado,

                        operador_referencia
                    )

                    VALUES (1, ?, ?, ?)

                    ON CONFLICT (id) DO NOTHING
                    """)) {

            statement.setQueryTimeout(5);

            statement.setLong(
                1,
                userId
            );

            statement.setString(
                2,
                institutionalEmail
            );

            statement.setString(
                3,
                operatorReference
            );

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "No se pudo designar al administrador inicial"
                );
            }
        }
    }

    // =====================================================
    // 9. RESULTADO INTERNO DEL REGISTRO
    // =====================================================

    record CreatedAdministrator(

        long personId,

        long userId

    ) {
    }
}
