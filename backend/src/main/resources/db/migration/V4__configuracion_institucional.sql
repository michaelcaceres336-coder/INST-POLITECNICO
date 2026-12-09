-- =====================================================
-- APP_POLI V2
-- Migracion: V4
-- Modulo: CORE
-- Descripcion: Configuracion institucional
-- =====================================================


CREATE TABLE core.tb_institucion (

    id SMALLINT NOT NULL DEFAULT 1,

    nombre_institucional VARCHAR(200) NOT NULL,

    nombre_corto VARCHAR(80),

    razon_social VARCHAR(250),

    ruc VARCHAR(11),

    direccion VARCHAR(300),

    correo_contacto VARCHAR(254),

    telefono VARCHAR(40),

    sitio_web VARCHAR(500),

    pais VARCHAR(2) NOT NULL DEFAULT 'PE',

    zona_horaria VARCHAR(100)
        NOT NULL DEFAULT 'America/Lima',

    idioma VARCHAR(20)
        NOT NULL DEFAULT 'es-PE',

    moneda VARCHAR(3)
        NOT NULL DEFAULT 'PEN',

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,


    -- =================================================
    -- CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_institucion

        PRIMARY KEY (id),


    -- =================================================
    -- UNA INSTITUCION POR INSTALACION
    -- =================================================

    CONSTRAINT ck_institucion_unica

        CHECK (id = 1),

    CONSTRAINT fk_institucion_instalacion

        FOREIGN KEY (id)

        REFERENCES core.tb_instalacion (id)

        ON DELETE RESTRICT,


    -- =================================================
    -- VALIDACION DE IDENTIDAD
    -- =================================================

    CONSTRAINT ck_institucion_nombre

        CHECK (
            BTRIM(nombre_institucional) <> ''
        ),

    CONSTRAINT ck_institucion_nombre_corto

        CHECK (
            nombre_corto IS NULL

            OR BTRIM(nombre_corto) <> ''
        ),

    CONSTRAINT ck_institucion_razon_social

        CHECK (
            razon_social IS NULL

            OR BTRIM(razon_social) <> ''
        ),

    CONSTRAINT ck_institucion_ruc

        CHECK (
            ruc IS NULL

            OR ruc ~ '^[0-9]{11}$'
        ),


    -- =================================================
    -- VALIDACION DE CONTACTO
    -- =================================================

    CONSTRAINT ck_institucion_direccion

        CHECK (
            direccion IS NULL

            OR BTRIM(direccion) <> ''
        ),

    CONSTRAINT ck_institucion_correo

        CHECK (
            correo_contacto IS NULL

            OR BTRIM(correo_contacto) <> ''
        ),

    CONSTRAINT ck_institucion_telefono

        CHECK (
            telefono IS NULL

            OR BTRIM(telefono) <> ''
        ),

    CONSTRAINT ck_institucion_sitio_web

        CHECK (
            sitio_web IS NULL

            OR sitio_web ~* '^https?://[^[:space:]]+$'
        ),


    -- =================================================
    -- CONFIGURACION REGIONAL
    -- =================================================

    CONSTRAINT ck_institucion_pais

        CHECK (
            pais ~ '^[A-Z]{2}$'
        ),

    CONSTRAINT ck_institucion_zona_horaria

        CHECK (
            BTRIM(zona_horaria) <> ''
        ),

    CONSTRAINT ck_institucion_idioma

        CHECK (
            BTRIM(idioma) <> ''
        ),

    CONSTRAINT ck_institucion_moneda

        CHECK (
            moneda ~ '^[A-Z]{3}$'
        ),


    -- =================================================
    -- CONTROL DE FECHAS
    -- =================================================

    CONSTRAINT ck_institucion_fechas

        CHECK (
            actualizado_en >= creado_en
        )
);


-- =====================================================
-- SEGURIDAD
-- =====================================================

REVOKE ALL
ON TABLE core.tb_institucion
FROM PUBLIC;


-- =====================================================
-- DOCUMENTACION
-- =====================================================

COMMENT ON TABLE core.tb_institucion IS
    'Configuracion general de la institucion';

COMMENT ON COLUMN core.tb_institucion.id IS
    'Identificador unico asociado a la instalacion';

COMMENT ON COLUMN core.tb_institucion.nombre_institucional IS
    'Nombre visible de la institucion';

COMMENT ON COLUMN core.tb_institucion.nombre_corto IS
    'Nombre abreviado para interfaces y reportes';

COMMENT ON COLUMN core.tb_institucion.razon_social IS
    'Denominacion legal de la institucion';

COMMENT ON COLUMN core.tb_institucion.ruc IS
    'Registro Unico de Contribuyentes';

COMMENT ON COLUMN core.tb_institucion.zona_horaria IS
    'Zona horaria institucional';

COMMENT ON COLUMN core.tb_institucion.moneda IS
    'Moneda predeterminada de la institucion';