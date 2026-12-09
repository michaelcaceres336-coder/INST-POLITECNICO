-- =====================================================
-- APP_POLI V2
-- Migracion: V3
-- Modulo: SEGURIDAD
-- Descripcion: Auditoria de llaves de recuperacion
-- =====================================================


-- =====================================================
-- 1. RESTRICCIONES PARA REFERENCIAS DE AUDITORIA
-- =====================================================

ALTER TABLE seguridad.tb_llave_acceso

    ADD CONSTRAINT uq_llave_titular_auditoria
    UNIQUE (id, usuario_id);


ALTER TABLE seguridad.tb_llave_acceso

    ADD CONSTRAINT uq_llave_sucesion_auditoria
    UNIQUE (
        id,
        usuario_id,
        llave_anterior_id
    );


-- =====================================================
-- 2. HISTORIAL DE EVENTOS
-- =====================================================

CREATE TABLE seguridad.tb_evento_llave (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    tipo_evento VARCHAR(30) NOT NULL,

    usuario_id BIGINT NOT NULL,

    llave_id BIGINT NOT NULL,

    llave_reemplazo_id BIGINT,

    actor_tipo VARCHAR(30) NOT NULL,

    actor_usuario_id BIGINT,

    actor_referencia VARCHAR(150),

    fecha_evento TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    usuario_bd TEXT NOT NULL
        DEFAULT SESSION_USER,

    CONSTRAINT pk_evento_llave
        PRIMARY KEY (id),

    CONSTRAINT fk_evento_llave_usuario
        FOREIGN KEY (usuario_id)
        REFERENCES seguridad.tb_usuario (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_evento_llave_actor
        FOREIGN KEY (actor_usuario_id)
        REFERENCES seguridad.tb_usuario (id)
        ON DELETE RESTRICT,

    CONSTRAINT fk_evento_llave_titular
        FOREIGN KEY (llave_id, usuario_id)
        REFERENCES seguridad.tb_llave_acceso (
            id,
            usuario_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT fk_evento_llave_reemplazo
        FOREIGN KEY (
            llave_reemplazo_id,
            usuario_id,
            llave_id
        )
        REFERENCES seguridad.tb_llave_acceso (
            id,
            usuario_id,
            llave_anterior_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT uq_evento_llave_operacion
        UNIQUE (
            tipo_evento,
            llave_id
        ),

    CONSTRAINT uq_evento_llave_reemplazo
        UNIQUE (llave_reemplazo_id),

    CONSTRAINT ck_evento_llave_tipo
        CHECK (
            tipo_evento IN (
                'EMISION_INICIAL',
                'RENOVACION',
                'REVOCACION',
                'REEMISION'
            )
        ),

    CONSTRAINT ck_evento_llave_reemplazo
        CHECK (
            (
                tipo_evento IN (
                    'RENOVACION',
                    'REEMISION'
                )
                AND llave_reemplazo_id IS NOT NULL
                AND llave_reemplazo_id <> llave_id
            )
            OR
            (
                tipo_evento IN (
                    'EMISION_INICIAL',
                    'REVOCACION'
                )
                AND llave_reemplazo_id IS NULL
            )
        ),

    CONSTRAINT ck_evento_llave_actor
        CHECK (
            (
                actor_tipo = 'USUARIO_INTERNO'
                AND actor_usuario_id IS NOT NULL
                AND actor_referencia IS NULL
            )
            OR
            (
                actor_tipo = 'OPERADOR_TECNICO'
                AND actor_usuario_id IS NULL
                AND actor_referencia IS NOT NULL
                AND BTRIM(actor_referencia) <> ''
            )
        )
);


-- =====================================================
-- 3. INDICES
-- =====================================================

CREATE INDEX idx_evento_llave_usuario_fecha

ON seguridad.tb_evento_llave (
    usuario_id,
    fecha_evento DESC
);


CREATE INDEX idx_evento_llave_fecha

ON seguridad.tb_evento_llave (
    fecha_evento DESC
);


-- =====================================================
-- 4. PROTECCION
-- =====================================================

REVOKE ALL
ON TABLE seguridad.tb_evento_llave
FROM PUBLIC;


REVOKE ALL
ON SEQUENCE seguridad.tb_evento_llave_id_seq
FROM PUBLIC;


-- =====================================================
-- 5. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_evento_llave IS
    'Auditoria de operaciones exitosas sobre llaves';

COMMENT ON COLUMN seguridad.tb_evento_llave.usuario_id IS
    'Usuario titular de la llave';

COMMENT ON COLUMN seguridad.tb_evento_llave.actor_usuario_id IS
    'Usuario interno responsable de la operacion';

COMMENT ON COLUMN seguridad.tb_evento_llave.actor_referencia IS
    'Identificador verificado del operador tecnico, no secreto';

COMMENT ON COLUMN seguridad.tb_evento_llave.usuario_bd IS
    'Usuario PostgreSQL que registro la operacion';