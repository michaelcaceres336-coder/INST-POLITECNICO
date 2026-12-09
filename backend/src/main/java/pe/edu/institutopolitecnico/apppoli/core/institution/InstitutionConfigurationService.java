
package pe.edu.institutopolitecnico.apppoli.core.institution;

import java.sql.Connection;
import java.sql.SQLException;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

final class InstitutionConfigurationService {

    // =====================================================
    // 1. CONSULTAR CONFIGURACION INSTITUCIONAL
    // =====================================================

    Optional<InstitutionData> find(
            Connection connection)
            throws SQLException {

        Objects.requireNonNull(connection);

        try (var statement =
                connection.prepareStatement("""
                    SELECT
                        nombre_institucional,
                        nombre_corto,
                        razon_social,
                        ruc,
                        direccion,
                        correo_contacto,
                        telefono,
                        sitio_web,
                        pais,
                        zona_horaria,
                        idioma,
                        moneda

                    FROM core.tb_institucion

                    WHERE id = 1
                    """)) {

            statement.setQueryTimeout(5);

            try (var result =
                    statement.executeQuery()) {

                if (!result.next()) {

                    return Optional.empty();
                }

                InstitutionData institution =
                        new InstitutionData(

                            result.getString(1),
                            result.getString(2),
                            result.getString(3),
                            result.getString(4),
                            result.getString(5),
                            result.getString(6),
                            result.getString(7),
                            result.getString(8),
                            result.getString(9),
                            result.getString(10),
                            result.getString(11),
                            result.getString(12)
                        );

                return Optional.of(institution);
            }
        }
    }

    // =====================================================
    // 2. REGISTRAR INSTITUCION INICIAL
    // =====================================================

    void createInitial(
            Connection connection,
            UUID expectedInstallation,
            InstitutionData institution)
            throws SQLException {

        Objects.requireNonNull(connection);

        Objects.requireNonNull(expectedInstallation);

        Objects.requireNonNull(institution);

        requireWriteTransaction(connection);

        lockInstallation(
                connection,
                expectedInstallation
        );

        insertInstitution(
                connection,
                institution
        );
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

                String state =
                        result.getString(2);

                if (!"PENDIENTE_CONFIGURACION"
                        .equals(state)) {

                    throw new IllegalStateException(
                        "Instalacion no admite configuracion inicial"
                    );
                }
            }
        }
    }

    // =====================================================
    // 5. INSERTAR INSTITUCION
    // =====================================================

    private void insertInstitution(
            Connection connection,
            InstitutionData institution)
            throws SQLException {

        try (var statement =
                connection.prepareStatement("""
                    INSERT INTO core.tb_institucion (

                        id,

                        nombre_institucional,

                        nombre_corto,

                        razon_social,

                        ruc,

                        direccion,

                        correo_contacto,

                        telefono,

                        sitio_web,

                        pais,

                        zona_horaria,

                        idioma,

                        moneda
                    )

                    VALUES (

                        1,

                        ?, ?, ?, ?,

                        ?, ?, ?, ?,

                        ?, ?, ?, ?
                    )

                    ON CONFLICT (id) DO NOTHING
                    """)) {

            statement.setQueryTimeout(5);

            statement.setString(
                1,
                institution.nombreInstitucional()
            );

            statement.setString(
                2,
                institution.nombreCorto()
            );

            statement.setString(
                3,
                institution.razonSocial()
            );

            statement.setString(
                4,
                institution.ruc()
            );

            statement.setString(
                5,
                institution.direccion()
            );

            statement.setString(
                6,
                institution.correoContacto()
            );

            statement.setString(
                7,
                institution.telefono()
            );

            statement.setString(
                8,
                institution.sitioWeb()
            );

            statement.setString(
                9,
                institution.pais()
            );

            statement.setString(
                10,
                institution.zonaHoraria()
            );

            statement.setString(
                11,
                institution.idioma()
            );

            statement.setString(
                12,
                institution.moneda()
            );

            if (statement.executeUpdate() != 1) {

                throw new IllegalStateException(
                    "La institucion ya esta registrada"
                );
            }
        }
    }
}
