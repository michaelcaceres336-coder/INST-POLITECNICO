
-- =====================================================
-- APP_POLI V2
-- Migracion: V5
-- Modulo: CORE
-- Descripcion: Administrador inicial de la instalacion
-- =====================================================


CREATE TABLE core.tb_administrador_inicial (

    id SMALLINT NOT NULL DEFAULT 1,

    usuario_id BIGINT NOT NULL,

    correo_institucional_declarado VARCHAR(254) NOT NULL,

    operador_referencia VARCHAR(80) NOT NULL,

    registrado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,


    -- =================================================
    -- CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_administrador_inicial

        PRIMARY KEY (id),


    -- =================================================
    -- UN ADMINISTRADOR FUNDADOR POR INSTALACION
    -- =================================================

    CONSTRAINT ck_administrador_inicial_unico

        CHECK (id = 1),


    -- =================================================
    -- RELACION CON LA INSTITUCION
    -- =================================================

    CONSTRAINT fk_administrador_inicial_institucion

        FOREIGN KEY (id)

        REFERENCES core.tb_institucion (id)

        ON DELETE RESTRICT,


    -- =================================================
    -- RELACION CON EL USUARIO INTERNO
    -- =================================================

    CONSTRAINT fk_administrador_inicial_usuario

        FOREIGN KEY (usuario_id)

        REFERENCES seguridad.tb_usuario (id)

        ON DELETE RESTRICT,

    CONSTRAINT uq_administrador_inicial_usuario

        UNIQUE (usuario_id),


    -- =================================================
    -- VALIDACION BASICA DEL CORREO DECLARADO
    -- =================================================

    CONSTRAINT ck_administrador_inicial_correo

        CHECK (

            correo_institucional_declarado =
                BTRIM(correo_institucional_declarado)

            AND correo_institucional_declarado
                ~ '^[^[:space:]@]+@[^[:space:]@]+$'
        ),


    -- =================================================
    -- IDENTIFICACION DEL OPERADOR TECNICO
    -- =================================================

    CONSTRAINT ck_administrador_inicial_operador

        CHECK (

            operador_referencia
                ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}$'
        )
);


-- =====================================================
-- SEGURIDAD
-- =====================================================

REVOKE ALL

ON TABLE core.tb_administrador_inicial

FROM PUBLIC;


-- =====================================================
-- DOCUMENTACION
-- =====================================================

COMMENT ON TABLE core.tb_administrador_inicial IS
    'Designacion del administrador fundador durante la configuracion inicial de APP_POLI';

COMMENT ON COLUMN core.tb_administrador_inicial.id IS
    'Identificador de la institucion asociada a la instalacion';

COMMENT ON COLUMN core.tb_administrador_inicial.usuario_id IS
    'Usuario interno designado como administrador inicial';

COMMENT ON COLUMN core.tb_administrador_inicial.correo_institucional_declarado IS
    'Correo declarado pendiente de vinculacion con una identidad institucional verificada';

COMMENT ON COLUMN core.tb_administrador_inicial.operador_referencia IS
    'Referencia del operador tecnico autorizado que realiza la designacion';

COMMENT ON COLUMN core.tb_administrador_inicial.registrado_en IS
    'Fecha y hora del registro inicial del administrador';
