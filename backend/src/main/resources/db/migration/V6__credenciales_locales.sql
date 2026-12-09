
-- =====================================================
-- APP_POLI V2
-- Migracion: V6
-- Modulo: SEGURIDAD
-- Descripcion: Credenciales locales de contingencia
-- =====================================================


CREATE TABLE seguridad.tb_credencial_local (

    usuario_id BIGINT NOT NULL,

    contrasena_hash VARCHAR(255) NOT NULL,

    estado VARCHAR(30) NOT NULL
        DEFAULT 'PENDIENTE_ACTIVACION',

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    activado_en TIMESTAMPTZ,

    revocado_en TIMESTAMPTZ,


    -- =================================================
    -- CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_credencial_local

        PRIMARY KEY (usuario_id),


    -- =================================================
    -- RELACION CON USUARIO INTERNO
    -- =================================================

    CONSTRAINT fk_credencial_local_usuario

        FOREIGN KEY (usuario_id)

        REFERENCES seguridad.tb_usuario (id)

        ON DELETE RESTRICT,


    -- =================================================
    -- FORMATO DEL HASH ARGON2ID
    -- =================================================

    CONSTRAINT ck_credencial_local_hash

        CHECK (

            CHAR_LENGTH(contrasena_hash)
                BETWEEN 40 AND 255

            AND contrasena_hash ~

                '^[$]argon2id[$]v=19[$]m=[0-9]+,t=[0-9]+,p=[0-9]+[$][A-Za-z0-9+/]+[$][A-Za-z0-9+/]+$'
        ),


    -- =================================================
    -- ESTADOS PERMITIDOS
    -- =================================================

    CONSTRAINT ck_credencial_local_estado

        CHECK (

            estado IN (

                'PENDIENTE_ACTIVACION',

                'ACTIVA',

                'REVOCADA'
            )
        ),


    -- =================================================
    -- COHERENCIA DE FECHAS
    -- =================================================

    CONSTRAINT ck_credencial_local_fechas

        CHECK (

            actualizado_en >= creado_en

            AND (

                activado_en IS NULL

                OR (

                    activado_en >= creado_en

                    AND activado_en <= actualizado_en
                )
            )

            AND (

                revocado_en IS NULL

                OR (

                    revocado_en >= creado_en

                    AND revocado_en <= actualizado_en

                    AND (

                        activado_en IS NULL

                        OR revocado_en >= activado_en
                    )
                )
            )
        ),


    -- =================================================
    -- COHERENCIA DEL ESTADO DE LA CREDENCIAL
    -- =================================================

    CONSTRAINT ck_credencial_local_ciclo_vida

        CHECK (

            (

                estado = 'PENDIENTE_ACTIVACION'

                AND activado_en IS NULL

                AND revocado_en IS NULL
            )

            OR

            (

                estado = 'ACTIVA'

                AND activado_en IS NOT NULL

                AND revocado_en IS NULL
            )

            OR

            (

                estado = 'REVOCADA'

                AND revocado_en IS NOT NULL
            )
        )
);


-- =====================================================
-- SEGURIDAD
-- =====================================================

REVOKE ALL

ON TABLE seguridad.tb_credencial_local

FROM PUBLIC;


-- =====================================================
-- DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_credencial_local IS
    'Credenciales locales para autenticacion administrativa independiente de Microsoft 365';

COMMENT ON COLUMN seguridad.tb_credencial_local.usuario_id IS
    'Usuario interno propietario de la credencial local';

COMMENT ON COLUMN seguridad.tb_credencial_local.contrasena_hash IS
    'Hash Argon2id en formato PHC con salt y parametros criptograficos';

COMMENT ON COLUMN seguridad.tb_credencial_local.estado IS
    'Estado del ciclo de vida de la credencial local';

COMMENT ON COLUMN seguridad.tb_credencial_local.creado_en IS
    'Fecha de creacion de la credencial';

COMMENT ON COLUMN seguridad.tb_credencial_local.actualizado_en IS
    'Fecha de la ultima actualizacion';

COMMENT ON COLUMN seguridad.tb_credencial_local.activado_en IS
    'Fecha de activacion de la credencial';

COMMENT ON COLUMN seguridad.tb_credencial_local.revocado_en IS
    'Fecha de revocacion de la credencial';
