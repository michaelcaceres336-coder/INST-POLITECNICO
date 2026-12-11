
-- =====================================================
-- APP_POLI V2
-- Migracion: V9
-- Modulo: SEGURIDAD
-- Descripcion: Auditoria general de seguridad
-- =====================================================


CREATE TABLE seguridad.tb_evento_seguridad (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    uuid_instalacion UUID NOT NULL,

    correlacion_id UUID NOT NULL,

    tipo_evento VARCHAR(50) NOT NULL,

    resultado VARCHAR(20) NOT NULL,

    motivo VARCHAR(50),

    actor_tipo VARCHAR(30) NOT NULL,

    actor_usuario_id BIGINT,

    actor_referencia VARCHAR(80),

    autorizacion_id UUID,

    usuario_objetivo_id BIGINT,

    autenticador_id UUID,

    fecha_evento TIMESTAMPTZ NOT NULL
        DEFAULT pg_catalog.clock_timestamp(),

    usuario_bd TEXT NOT NULL
        DEFAULT SESSION_USER,


    -- =================================================
    -- 1. CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_evento_seguridad
        PRIMARY KEY (id),


    -- =================================================
    -- 2. RELACION CON LA INSTALACION
    -- =================================================

    CONSTRAINT fk_evento_seguridad_instalacion

        FOREIGN KEY (uuid_instalacion)

        REFERENCES core.tb_instalacion (
            uuid_instalacion
        )

        ON DELETE RESTRICT,


    -- =================================================
    -- 3. RELACION CON EL ACTOR
    -- =================================================

    CONSTRAINT fk_evento_seguridad_actor

        FOREIGN KEY (actor_usuario_id)

        REFERENCES seguridad.tb_usuario (id)

        ON DELETE RESTRICT,


    -- =================================================
    -- 4. RELACION CON EL USUARIO OBJETIVO
    -- =================================================

    CONSTRAINT fk_evento_seguridad_objetivo

        FOREIGN KEY (usuario_objetivo_id)

        REFERENCES seguridad.tb_usuario (id)

        ON DELETE RESTRICT,


    -- =================================================
    -- 5. TIPOS DE EVENTOS
    -- =================================================

    CONSTRAINT ck_evento_seguridad_tipo

        CHECK (

            tipo_evento IN (

                'AUTORIZACION_INSTALACION',

                'CONFIGURACION_INSTITUCIONAL',

                'REGISTRO_ADMINISTRADOR_INICIAL',

                'REGISTRO_CREDENCIAL_LOCAL',

                'ACTIVACION_CREDENCIAL_LOCAL',

                'CAMBIO_CONTRASENA_LOCAL',

                'REVOCACION_CREDENCIAL_LOCAL',

                'PREPARACION_TOTP',

                'CANCELACION_TOTP',

                'REGISTRO_TOTP',

                'CONFIRMACION_TOTP',

                'REVOCACION_TOTP',

                'HABILITACION_USUARIO',

                'DESHABILITACION_USUARIO',

                'ASIGNACION_ROL',

                'REVOCACION_ROL',

                'VINCULACION_IDENTIDAD_M365',

                'AUTENTICACION_M365',

                'AUTENTICACION_LOCAL',

                'ACCESO_DENEGADO',

                'CIERRE_SESION',

                'FINALIZACION_INSTALACION'
            )
        ),


    -- =================================================
    -- 6. RESULTADOS PERMITIDOS
    -- =================================================

    CONSTRAINT ck_evento_seguridad_resultado

        CHECK (

            resultado IN (

                'EXITO',

                'RECHAZADO',

                'ERROR'
            )
        ),


    -- =================================================
    -- 7. MOTIVOS CONTROLADOS
    --
    -- No almacenar mensajes libres ni excepciones.
    -- =================================================

    CONSTRAINT ck_evento_seguridad_motivo

        CHECK (

            motivo IS NULL

            OR motivo IN (

                'AUTORIZACION_INVALIDA',

                'AUTORIZACION_EXPIRADA',

                'INSTALACION_NO_DISPONIBLE',

                'IDENTIDAD_NO_VERIFICADA',

                'CREDENCIAL_INVALIDA',

                'CREDENCIAL_NO_ACTIVA',

                'USUARIO_DESHABILITADO',

                'TOTP_INVALIDO',

                'TOTP_REUTILIZADO',

                'VINCULACION_EXPIRADA',

                'LIMITE_INTENTOS',

                'LIMITE_VINCULACIONES',

                'PERMISOS_INSUFICIENTES',

                'OPERACION_NO_PERMITIDA',

                'ESTADO_INCOMPATIBLE',

                'CONFLICTO_CONCURRENCIA',

                'CLAVE_CRIPTOGRAFICA_NO_DISPONIBLE',

                'ERROR_CRIPTOGRAFICO',

                'ERROR_BASE_DATOS',

                'ERROR_PROVEEDOR_IDENTIDAD',

                'RESULTADO_TRANSACCIONAL_DESCONOCIDO',

                'ERROR_INTERNO'
            )
        ),


    -- =================================================
    -- 8. COHERENCIA DEL RESULTADO
    -- =================================================

    CONSTRAINT ck_evento_seguridad_resultado_motivo

        CHECK (

            (

                resultado = 'EXITO'

                AND motivo IS NULL

            )

            OR

            (

                resultado IN (
                    'RECHAZADO',
                    'ERROR'
                )

                AND motivo IS NOT NULL
            )
        ),


    -- =================================================
    -- 9. IDENTIFICACION DEL ACTOR
    -- =================================================

    CONSTRAINT ck_evento_seguridad_actor_tipo

        CHECK (

            actor_tipo IN (

                'USUARIO_INTERNO',

                'OPERADOR_TECNICO',

                'AUTORIZACION_TECNICA',

                'SISTEMA',

                'NO_IDENTIFICADO'
            )
        ),


    CONSTRAINT ck_evento_seguridad_actor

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

            )

            OR

            (

                actor_tipo = 'AUTORIZACION_TECNICA'

                AND actor_usuario_id IS NULL

                AND actor_referencia IS NULL

                AND autorizacion_id IS NOT NULL

            )

            OR

            (

                actor_tipo = 'SISTEMA'

                AND actor_usuario_id IS NULL

                AND actor_referencia IS NULL

            )

            OR

            (

                actor_tipo = 'NO_IDENTIFICADO'

                AND actor_usuario_id IS NULL

                AND actor_referencia IS NULL

                AND autorizacion_id IS NULL

                AND resultado <> 'EXITO'
            )
        ),


    -- =================================================
    -- 10. REFERENCIA DEL OPERADOR
    -- =================================================

    CONSTRAINT ck_evento_seguridad_referencia

        CHECK (

            actor_referencia IS NULL

            OR actor_referencia ~

                '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}$'
        ),


    -- =================================================
    -- 11. IDENTIFICADORES TECNICOS VALIDOS
    -- =================================================

    CONSTRAINT ck_evento_seguridad_correlacion

        CHECK (

            correlacion_id <>

                '00000000-0000-0000-0000-000000000000'::UUID
        ),


    CONSTRAINT ck_evento_seguridad_autorizacion

        CHECK (

            autorizacion_id IS NULL

            OR autorizacion_id <>

                '00000000-0000-0000-0000-000000000000'::UUID
        ),


    CONSTRAINT ck_evento_seguridad_autenticador

        CHECK (

            autenticador_id IS NULL

            OR autenticador_id <>

                '00000000-0000-0000-0000-000000000000'::UUID
        )
);


-- =====================================================
-- 12. INDICES DE CONSULTA
-- =====================================================

CREATE INDEX ix_evento_seguridad_fecha

ON seguridad.tb_evento_seguridad (

    fecha_evento DESC,

    id DESC
);


CREATE INDEX ix_evento_seguridad_tipo_fecha

ON seguridad.tb_evento_seguridad (

    tipo_evento,

    fecha_evento DESC
);


CREATE INDEX ix_evento_seguridad_actor

ON seguridad.tb_evento_seguridad (

    actor_usuario_id,

    fecha_evento DESC
)

WHERE actor_usuario_id IS NOT NULL;


CREATE INDEX ix_evento_seguridad_objetivo

ON seguridad.tb_evento_seguridad (

    usuario_objetivo_id,

    fecha_evento DESC
)

WHERE usuario_objetivo_id IS NOT NULL;


CREATE INDEX ix_evento_seguridad_correlacion

ON seguridad.tb_evento_seguridad (

    correlacion_id,

    id
);


CREATE INDEX ix_evento_seguridad_autenticador

ON seguridad.tb_evento_seguridad (

    autenticador_id,

    fecha_evento DESC
)

WHERE autenticador_id IS NOT NULL;


-- =====================================================
-- 13. PROTECCION DE TABLA Y SECUENCIA
-- =====================================================

REVOKE ALL

ON TABLE seguridad.tb_evento_seguridad

FROM PUBLIC;


REVOKE ALL

ON SEQUENCE seguridad.tb_evento_seguridad_id_seq

FROM PUBLIC;


-- =====================================================
-- 14. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_evento_seguridad IS

    'Historial de operaciones de seguridad, autenticacion y configuracion institucional';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.uuid_instalacion IS

    'Identificador permanente de la instalacion auditada';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.correlacion_id IS

    'Identificador generado por el servidor para agrupar eventos de una operacion';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.tipo_evento IS

    'Operacion de seguridad registrada mediante codigo controlado';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.resultado IS

    'Resultado de la operacion: EXITO, RECHAZADO o ERROR';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.motivo IS

    'Codigo controlado de rechazo o error, sin mensajes libres';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.actor_usuario_id IS

    'Usuario interno responsable de la operacion';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.actor_referencia IS

    'Referencia verificada del operador tecnico, nunca un token o secreto';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.autorizacion_id IS

    'Identificador interno no secreto de la autorizacion tecnica';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.usuario_objetivo_id IS

    'Usuario afectado por la operacion de seguridad';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.autenticador_id IS

    'Identificador tecnico de un autenticador temporal o persistente';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.fecha_evento IS

    'Fecha y hora de registro del evento en PostgreSQL';


COMMENT ON COLUMN seguridad.tb_evento_seguridad.usuario_bd IS

    'Cuenta PostgreSQL de la sesion que registra el evento';
