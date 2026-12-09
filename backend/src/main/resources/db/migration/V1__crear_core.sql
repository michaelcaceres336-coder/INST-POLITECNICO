-- =====================================================
-- APP_POLI V2
-- Migracion: V1
-- Modulo: CORE
-- Descripcion: Registro inicial de instalacion
-- Motor: PostgreSQL
-- =====================================================

REVOKE ALL ON SCHEMA core FROM PUBLIC;

CREATE TABLE core.tb_instalacion (

    id SMALLINT NOT NULL DEFAULT 1,

    uuid_instalacion UUID NOT NULL
        DEFAULT pg_catalog.gen_random_uuid(),

    estado VARCHAR(40) NOT NULL
        DEFAULT 'PENDIENTE_CONFIGURACION',

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_instalacion
        PRIMARY KEY (id),

    CONSTRAINT uq_instalacion_uuid
        UNIQUE (uuid_instalacion),

    CONSTRAINT ck_instalacion_registro_unico
        CHECK (id = 1),

    CONSTRAINT ck_instalacion_estado
        CHECK (
            estado IN (
                'PENDIENTE_CONFIGURACION',
                'OPERATIVO'
            )
        ),

    CONSTRAINT ck_instalacion_fechas
        CHECK (actualizado_en >= creado_en)
);

REVOKE ALL
ON TABLE core.tb_instalacion
FROM PUBLIC;

INSERT INTO core.tb_instalacion (id)
VALUES (1);

COMMENT ON TABLE core.tb_instalacion IS
    'Registro unico de instalacion de APP_POLI V2';

COMMENT ON COLUMN core.tb_instalacion.uuid_instalacion IS
    'Identificador permanente de la instalacion';

COMMENT ON COLUMN core.tb_instalacion.estado IS
    'Estado persistente de configuracion institucional';