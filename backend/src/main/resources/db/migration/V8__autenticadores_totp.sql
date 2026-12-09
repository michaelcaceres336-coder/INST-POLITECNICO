
-- =====================================================
-- APP_POLI V2
-- Migracion: V8
-- Modulo: SEGURIDAD
-- Descripcion: Autenticadores TOTP individuales
-- =====================================================


CREATE TABLE seguridad.tb_autenticador_totp (

    id UUID NOT NULL,

    usuario_id BIGINT NOT NULL,

    secreto_cifrado BYTEA,

    nonce BYTEA NOT NULL,

    version_clave INTEGER NOT NULL,

    algoritmo VARCHAR(15) NOT NULL
        DEFAULT 'SHA1',

    digitos SMALLINT NOT NULL
        DEFAULT 6,

    periodo_segundos SMALLINT NOT NULL
        DEFAULT 30,

    estado VARCHAR(30) NOT NULL
        DEFAULT 'PENDIENTE_CONFIRMACION',

    ultimo_intervalo_utilizado BIGINT,

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    vence_confirmacion_en TIMESTAMPTZ NOT NULL
        DEFAULT (
            CURRENT_TIMESTAMP
            + INTERVAL '10 minutes'
        ),

    confirmado_en TIMESTAMPTZ,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    revocado_en TIMESTAMPTZ,

    motivo_revocacion VARCHAR(40),


    -- =================================================
    -- 1. CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_autenticador_totp

        PRIMARY KEY (id),


    -- =================================================
    -- 2. RELACION CON CREDENCIAL LOCAL
    -- =================================================

    CONSTRAINT fk_autenticador_totp_credencial

        FOREIGN KEY (usuario_id)

        REFERENCES seguridad.tb_credencial_local (
            usuario_id
        )

        ON DELETE RESTRICT,


    -- =================================================
    -- 3. PARAMETROS TOTP
    -- =================================================

    CONSTRAINT ck_autenticador_totp_algoritmo

        CHECK (algoritmo = 'SHA1'),

    CONSTRAINT ck_autenticador_totp_digitos

        CHECK (digitos = 6),

    CONSTRAINT ck_autenticador_totp_periodo

        CHECK (periodo_segundos = 30),


    -- =================================================
    -- 4. PARAMETROS DE CIFRADO AES-GCM
    -- =================================================

    CONSTRAINT ck_autenticador_totp_nonce

        CHECK (
            OCTET_LENGTH(nonce) = 12
        ),

    CONSTRAINT ck_autenticador_totp_version_clave

        CHECK (
            version_clave >= 1
        ),

    CONSTRAINT uq_autenticador_totp_nonce

        UNIQUE (
            version_clave,
            nonce
        ),


    -- =================================================
    -- 5. ESTADOS PERMITIDOS
    -- =================================================

    CONSTRAINT ck_autenticador_totp_estado

        CHECK (

            estado IN (

                'PENDIENTE_CONFIRMACION',

                'ACTIVO',

                'REVOCADO'
            )
        ),


    -- =================================================
    -- 6. PROTECCION DEL SECRETO
    --
    -- 20 bytes de secreto TOTP
    -- 16 bytes de etiqueta de autenticacion GCM
    -- Total: 36 bytes
    -- =================================================

    CONSTRAINT ck_autenticador_totp_secreto

        CHECK (

            (

                estado IN (

                    'PENDIENTE_CONFIRMACION',

                    'ACTIVO'
                )

                AND secreto_cifrado IS NOT NULL

                AND OCTET_LENGTH(
                    secreto_cifrado
                ) = 36
            )

            OR

            (

                estado = 'REVOCADO'

                AND secreto_cifrado IS NULL
            )
        ),


    -- =================================================
    -- 7. PROTECCION CONTRA REUTILIZACION
    -- =================================================

    CONSTRAINT ck_autenticador_totp_intervalo

        CHECK (

            ultimo_intervalo_utilizado IS NULL

            OR ultimo_intervalo_utilizado >= 0
        ),


    -- =================================================
    -- 8. COHERENCIA DE FECHAS
    -- =================================================

    CONSTRAINT ck_autenticador_totp_fechas

        CHECK (

            actualizado_en >= creado_en

            AND vence_confirmacion_en > creado_en

            AND vence_confirmacion_en <=
                creado_en + INTERVAL '10 minutes'

            AND (

                confirmado_en IS NULL

                OR (

                    confirmado_en >= creado_en

                    AND confirmado_en <
                        vence_confirmacion_en

                    AND confirmado_en <= actualizado_en
                )
            )

            AND (

                revocado_en IS NULL

                OR (

                    revocado_en >= creado_en

                    AND revocado_en <= actualizado_en

                    AND (

                        confirmado_en IS NULL

                        OR revocado_en >= confirmado_en
                    )
                )
            )
        ),


    -- =================================================
    -- 9. COHERENCIA DE CONFIRMACION
    -- =================================================

    CONSTRAINT ck_autenticador_totp_confirmacion

        CHECK (

            (

                confirmado_en IS NULL

                AND ultimo_intervalo_utilizado IS NULL
            )

            OR

            (

                confirmado_en IS NOT NULL

                AND ultimo_intervalo_utilizado IS NOT NULL
            )
        ),


    -- =================================================
    -- 10. MOTIVOS DE REVOCACION
    -- =================================================

    CONSTRAINT ck_autenticador_totp_motivo

        CHECK (

            motivo_revocacion IS NULL

            OR motivo_revocacion IN (

                'PERDIDA_DISPOSITIVO',

                'CAMBIO_DISPOSITIVO',

                'COMPROMISO_SEGURIDAD',

                'BAJA_USUARIO',

                'DECISION_ADMINISTRATIVA',

                'CONFIRMACION_EXPIRADA',

                'VINCULACION_CANCELADA'
            )
        ),


    -- =================================================
    -- 11. CICLO DE VIDA
    -- =================================================

    CONSTRAINT ck_autenticador_totp_ciclo_vida

        CHECK (

            (

                estado = 'PENDIENTE_CONFIRMACION'

                AND confirmado_en IS NULL

                AND ultimo_intervalo_utilizado IS NULL

                AND revocado_en IS NULL

                AND motivo_revocacion IS NULL
            )

            OR

            (

                estado = 'ACTIVO'

                AND confirmado_en IS NOT NULL

                AND ultimo_intervalo_utilizado IS NOT NULL

                AND revocado_en IS NULL

                AND motivo_revocacion IS NULL
            )

            OR

            (

                estado = 'REVOCADO'

                AND revocado_en IS NOT NULL

                AND motivo_revocacion IS NOT NULL

                AND secreto_cifrado IS NULL
            )
        )
);


-- =====================================================
-- 12. UN AUTENTICADOR NO REVOCADO POR USUARIO
-- =====================================================

CREATE UNIQUE INDEX ux_autenticador_totp_usuario_vigente

ON seguridad.tb_autenticador_totp (
    usuario_id
)

WHERE estado IN (

    'PENDIENTE_CONFIRMACION',

    'ACTIVO'
);


-- =====================================================
-- 13. CONSULTA DEL HISTORIAL
-- =====================================================

CREATE INDEX ix_autenticador_totp_usuario

ON seguridad.tb_autenticador_totp (

    usuario_id,

    creado_en DESC
);


-- =====================================================
-- 14. SEGURIDAD
-- =====================================================

REVOKE ALL

ON TABLE seguridad.tb_autenticador_totp

FROM PUBLIC;


-- =====================================================
-- 15. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_autenticador_totp IS
    'Autenticadores TOTP para autenticacion local de contingencia';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.id IS
    'Identificador generado por la aplicacion antes del cifrado';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.secreto_cifrado IS
    'Secreto TOTP cifrado mediante AES-256-GCM con etiqueta de autenticacion';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.nonce IS
    'Nonce de 96 bits del cifrado AES-GCM';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.version_clave IS
    'Version de la clave criptografica externa a PostgreSQL';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.ultimo_intervalo_utilizado IS
    'Ultimo intervalo TOTP aceptado para impedir su reutilizacion';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.vence_confirmacion_en IS
    'Limite temporal para confirmar la vinculacion inicial';

COMMENT ON COLUMN seguridad.tb_autenticador_totp.motivo_revocacion IS
    'Motivo por el que se invalido el autenticador';
