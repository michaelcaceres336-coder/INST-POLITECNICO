-- =====================================================
-- APP_POLI V2
-- Migracion: V2
-- Modulo: PERSONAS / SEGURIDAD
-- Descripcion: Identidad y llaves de recuperacion
-- =====================================================

CREATE SCHEMA personas;

CREATE SCHEMA seguridad;

REVOKE ALL ON SCHEMA personas FROM PUBLIC;
REVOKE ALL ON SCHEMA seguridad FROM PUBLIC;


-- =====================================================
-- 1. IDENTIDAD CENTRAL DE PERSONAS
-- =====================================================

CREATE TABLE personas.tb_persona (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    tipo_documento VARCHAR(20) NOT NULL,

    nro_documento VARCHAR(40) NOT NULL,

    pais_emisor_documento VARCHAR(2) NOT NULL,

    nombres VARCHAR(150) NOT NULL,

    apellido_paterno VARCHAR(150),

    apellido_materno VARCHAR(150),

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_persona
        PRIMARY KEY (id),

    CONSTRAINT uq_persona_documento
        UNIQUE (
            pais_emisor_documento,
            tipo_documento,
            nro_documento
        ),

    CONSTRAINT ck_persona_tipo_documento
        CHECK (
            tipo_documento ~ '^[A-Z0-9_]+$'
        ),

    CONSTRAINT ck_persona_nro_documento
        CHECK (
            nro_documento ~ '^[A-Z0-9]+$'
        ),

    CONSTRAINT ck_persona_pais_documento
        CHECK (
            pais_emisor_documento ~ '^[A-Z]{2}$'
        ),

    CONSTRAINT ck_persona_nombres
        CHECK (BTRIM(nombres) <> ''),

    CONSTRAINT ck_persona_apellido_paterno
        CHECK (
            apellido_paterno IS NULL
            OR BTRIM(apellido_paterno) <> ''
        ),

    CONSTRAINT ck_persona_apellido_materno
        CHECK (
            apellido_materno IS NULL
            OR BTRIM(apellido_materno) <> ''
        ),

    CONSTRAINT ck_persona_fechas
        CHECK (actualizado_en >= creado_en)
);


-- =====================================================
-- 2. USUARIO INTERNO
-- =====================================================

CREATE TABLE seguridad.tb_usuario (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    persona_id BIGINT NOT NULL,

    habilitado BOOLEAN NOT NULL DEFAULT FALSE,

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT pk_usuario
        PRIMARY KEY (id),

    CONSTRAINT uq_usuario_persona
        UNIQUE (persona_id),

    CONSTRAINT fk_usuario_persona
        FOREIGN KEY (persona_id)
        REFERENCES personas.tb_persona (id)
        ON DELETE RESTRICT,

    CONSTRAINT ck_usuario_fechas
        CHECK (actualizado_en >= creado_en)
);


-- =====================================================
-- 3. LLAVES DE RECUPERACION
-- =====================================================

CREATE TABLE seguridad.tb_llave_acceso (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    usuario_id BIGINT NOT NULL,

    codigo UUID NOT NULL
        DEFAULT pg_catalog.gen_random_uuid(),

    tipo VARCHAR(40) NOT NULL
        DEFAULT 'RECUPERACION_ADMINISTRATIVA',

    llave_hash BYTEA NOT NULL,

    generacion INTEGER NOT NULL,

    estado VARCHAR(15) NOT NULL
        DEFAULT 'VIGENTE',

    fecha_generacion TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    fecha_expiracion TIMESTAMPTZ NOT NULL,

    fecha_utilizacion TIMESTAMPTZ,

    fecha_revocacion TIMESTAMPTZ,

    motivo_revocacion VARCHAR(300),

    ip_utilizacion INET,

    llave_anterior_id BIGINT,

    generacion_anterior INTEGER
        GENERATED ALWAYS AS (generacion - 1)
        STORED,

    CONSTRAINT pk_llave_acceso
        PRIMARY KEY (id),

    CONSTRAINT uq_llave_codigo
        UNIQUE (codigo),

    CONSTRAINT uq_llave_hash
        UNIQUE (llave_hash),

    CONSTRAINT uq_llave_generacion
        UNIQUE (
            usuario_id,
            tipo,
            generacion
        ),

    CONSTRAINT uq_llave_identidad_generacion
        UNIQUE (
            id,
            usuario_id,
            tipo,
            generacion
        ),

    CONSTRAINT uq_llave_sucesora
        UNIQUE (llave_anterior_id),

    CONSTRAINT fk_llave_usuario
        FOREIGN KEY (usuario_id)
        REFERENCES seguridad.tb_usuario (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_llave_anterior
        FOREIGN KEY (
            llave_anterior_id,
            usuario_id,
            tipo,
            generacion_anterior
        )
        REFERENCES seguridad.tb_llave_acceso (
            id,
            usuario_id,
            tipo,
            generacion
        )
        ON DELETE RESTRICT,

    CONSTRAINT ck_llave_tipo
        CHECK (
            tipo = 'RECUPERACION_ADMINISTRATIVA'
        ),

    CONSTRAINT ck_llave_hash_longitud
        CHECK (
            OCTET_LENGTH(llave_hash) = 32
        ),

    CONSTRAINT ck_llave_generacion
        CHECK (generacion >= 1),

    CONSTRAINT ck_llave_cadena
        CHECK (
            (
                generacion = 1
                AND llave_anterior_id IS NULL
            )
            OR
            (
                generacion > 1
                AND llave_anterior_id IS NOT NULL
            )
        ),

    CONSTRAINT ck_llave_estado
        CHECK (
            estado IN (
                'VIGENTE',
                'UTILIZADA',
                'REVOCADA'
            )
        ),

    CONSTRAINT ck_llave_expiracion
        CHECK (
            fecha_expiracion > fecha_generacion
        ),

    CONSTRAINT ck_llave_fecha_utilizacion
        CHECK (
            fecha_utilizacion IS NULL
            OR (
                fecha_utilizacion >= fecha_generacion
                AND fecha_utilizacion < fecha_expiracion
            )
        ),

    CONSTRAINT ck_llave_fecha_revocacion
        CHECK (
            fecha_revocacion IS NULL
            OR fecha_revocacion >= fecha_generacion
        ),

    CONSTRAINT ck_llave_coherencia_estado
        CHECK (
            (
                estado = 'VIGENTE'
                AND fecha_utilizacion IS NULL
                AND fecha_revocacion IS NULL
                AND motivo_revocacion IS NULL
                AND ip_utilizacion IS NULL
            )
            OR
            (
                estado = 'UTILIZADA'
                AND fecha_utilizacion IS NOT NULL
                AND fecha_revocacion IS NULL
                AND motivo_revocacion IS NULL
            )
            OR
            (
                estado = 'REVOCADA'
                AND fecha_utilizacion IS NULL
                AND fecha_revocacion IS NOT NULL
                AND motivo_revocacion IS NOT NULL
                AND BTRIM(motivo_revocacion) <> ''
                AND ip_utilizacion IS NULL
            )
        )
);


-- Una sola llave vigente por usuario y finalidad.

CREATE UNIQUE INDEX uq_llave_vigente_usuario
ON seguridad.tb_llave_acceso (
    usuario_id,
    tipo
)
WHERE estado = 'VIGENTE';


-- =====================================================
-- 4. PROTECCION INICIAL
-- =====================================================

REVOKE ALL
ON ALL TABLES IN SCHEMA personas
FROM PUBLIC;

REVOKE ALL
ON ALL TABLES IN SCHEMA seguridad
FROM PUBLIC;

REVOKE ALL
ON ALL SEQUENCES IN SCHEMA personas
FROM PUBLIC;

REVOKE ALL
ON ALL SEQUENCES IN SCHEMA seguridad
FROM PUBLIC;


-- =====================================================
-- 5. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE personas.tb_persona IS
    'Identidad central de las personas de APP_POLI';

COMMENT ON TABLE seguridad.tb_usuario IS
    'Cuenta interna vinculada a una persona';

COMMENT ON TABLE seguridad.tb_llave_acceso IS
    'Historial de llaves de recuperacion administrativa';

COMMENT ON COLUMN seguridad.tb_llave_acceso.codigo IS
    'Referencia publica no secreta de la llave';

COMMENT ON COLUMN seguridad.tb_llave_acceso.llave_hash IS
    'Hash SHA-256 de la llave aleatoria de 256 bits';

COMMENT ON COLUMN seguridad.tb_llave_acceso.llave_anterior_id IS
    'Referencia a la generacion anterior de la llave';