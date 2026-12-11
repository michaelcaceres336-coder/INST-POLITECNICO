
-- =====================================================
-- APP_POLI V2
-- Migracion: V10
-- Modulo: SEGURIDAD
-- Descripcion: Roles y permisos institucionales (RBAC)
-- =====================================================


-- =====================================================
-- 1. CATALOGO DE ROLES
-- =====================================================

CREATE TABLE seguridad.tb_rol (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    codigo VARCHAR(60) NOT NULL,

    nombre VARCHAR(120) NOT NULL,

    descripcion VARCHAR(300),

    es_sistema BOOLEAN NOT NULL DEFAULT FALSE,

    habilitado BOOLEAN NOT NULL DEFAULT TRUE,

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,


    CONSTRAINT pk_rol
        PRIMARY KEY (id),

    CONSTRAINT uq_rol_codigo
        UNIQUE (codigo),

    CONSTRAINT ck_rol_codigo
        CHECK (
            codigo ~ '^[A-Z][A-Z0-9_]*$'
        ),

    CONSTRAINT ck_rol_nombre
        CHECK (
            BTRIM(nombre) <> ''
        ),

    CONSTRAINT ck_rol_descripcion
        CHECK (
            descripcion IS NULL
            OR BTRIM(descripcion) <> ''
        ),

    CONSTRAINT ck_rol_fechas
        CHECK (
            actualizado_en >= creado_en
        )
);


-- =====================================================
-- 2. CATALOGO DE PERMISOS
--
-- Formato: MODULO.RECURSO.OPERACION
-- =====================================================

CREATE TABLE seguridad.tb_permiso (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    codigo VARCHAR(100) NOT NULL,

    nombre VARCHAR(150) NOT NULL,

    descripcion VARCHAR(300),

    habilitado BOOLEAN NOT NULL DEFAULT TRUE,

    creado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    actualizado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,


    CONSTRAINT pk_permiso
        PRIMARY KEY (id),

    CONSTRAINT uq_permiso_codigo
        UNIQUE (codigo),

    CONSTRAINT ck_permiso_codigo
        CHECK (
            codigo ~
                '^[A-Z][A-Z0-9_]*([.][A-Z][A-Z0-9_]*){2}$'
        ),

    CONSTRAINT ck_permiso_nombre
        CHECK (
            BTRIM(nombre) <> ''
        ),

    CONSTRAINT ck_permiso_descripcion
        CHECK (
            descripcion IS NULL
            OR BTRIM(descripcion) <> ''
        ),

    CONSTRAINT ck_permiso_fechas
        CHECK (
            actualizado_en >= creado_en
        )
);


-- =====================================================
-- 3. PERMISOS ASIGNADOS A ROLES
-- =====================================================

CREATE TABLE seguridad.tb_rol_permiso (

    rol_id BIGINT NOT NULL,

    permiso_id BIGINT NOT NULL,

    asignado_en TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,


    CONSTRAINT pk_rol_permiso
        PRIMARY KEY (
            rol_id,
            permiso_id
        ),

    CONSTRAINT fk_rol_permiso_rol

        FOREIGN KEY (rol_id)

        REFERENCES seguridad.tb_rol (id)

        ON DELETE RESTRICT,

    CONSTRAINT fk_rol_permiso_permiso

        FOREIGN KEY (permiso_id)

        REFERENCES seguridad.tb_permiso (id)

        ON DELETE RESTRICT
);


-- =====================================================
-- 4. HISTORIAL DE ROLES ASIGNADOS A USUARIOS
--
-- Una asignacion revocada permanece como historial.
-- Una nueva asignacion genera otro registro.
-- =====================================================

CREATE TABLE seguridad.tb_usuario_rol (

    id BIGINT GENERATED ALWAYS AS IDENTITY,

    usuario_id BIGINT NOT NULL,

    rol_id BIGINT NOT NULL,

    asignado_en TIMESTAMPTZ NOT NULL
        DEFAULT pg_catalog.clock_timestamp(),

    revocado_en TIMESTAMPTZ,

    correlacion_asignacion_id UUID NOT NULL,

    correlacion_revocacion_id UUID,


    CONSTRAINT pk_usuario_rol

        PRIMARY KEY (id),

    CONSTRAINT fk_usuario_rol_usuario

        FOREIGN KEY (usuario_id)

        REFERENCES seguridad.tb_usuario (id)

        ON DELETE RESTRICT,

    CONSTRAINT fk_usuario_rol_rol

        FOREIGN KEY (rol_id)

        REFERENCES seguridad.tb_rol (id)

        ON DELETE RESTRICT,

    CONSTRAINT ck_usuario_rol_fechas

        CHECK (

            revocado_en IS NULL

            OR revocado_en >= asignado_en
        ),

    CONSTRAINT ck_usuario_rol_correlacion_asignacion

        CHECK (

            correlacion_asignacion_id <>

                '00000000-0000-0000-0000-000000000000'::UUID
        ),

    CONSTRAINT ck_usuario_rol_correlacion_revocacion

        CHECK (

            correlacion_revocacion_id IS NULL

            OR correlacion_revocacion_id <>

                '00000000-0000-0000-0000-000000000000'::UUID
        ),

    CONSTRAINT ck_usuario_rol_revocacion

        CHECK (

            (

                revocado_en IS NULL

                AND correlacion_revocacion_id IS NULL
            )

            OR

            (

                revocado_en IS NOT NULL

                AND correlacion_revocacion_id IS NOT NULL
            )
        )
);


-- =====================================================
-- 5. IMPEDIR ASIGNACIONES VIGENTES DUPLICADAS
-- =====================================================

CREATE UNIQUE INDEX ux_usuario_rol_vigente

ON seguridad.tb_usuario_rol (

    usuario_id,

    rol_id
)

WHERE revocado_en IS NULL;


-- =====================================================
-- 6. INDICES COMPLEMENTARIOS
-- =====================================================

CREATE INDEX ix_usuario_rol_historial

ON seguridad.tb_usuario_rol (

    usuario_id,

    asignado_en DESC
);


CREATE INDEX ix_usuario_rol_rol

ON seguridad.tb_usuario_rol (

    rol_id,

    usuario_id
);


CREATE INDEX ix_rol_permiso_permiso

ON seguridad.tb_rol_permiso (

    permiso_id,

    rol_id
);


-- =====================================================
-- 7. ROLES INICIALES DEL SISTEMA
-- =====================================================

INSERT INTO seguridad.tb_rol (

    codigo,

    nombre,

    descripcion,

    es_sistema,

    habilitado

)

VALUES

(

    'ADMINISTRADOR_INSTITUCIONAL',

    'Administrador institucional',

    'Administracion de la institucion y de la seguridad del sistema',

    TRUE,

    TRUE

),

(

    'ACCESO_CONTINGENCIA',

    'Acceso administrativo de contingencia',

    'Autorizacion adicional para autenticacion local administrativa',

    TRUE,

    TRUE

);


-- =====================================================
-- 8. PERMISOS INICIALES DEL CORE
-- =====================================================

INSERT INTO seguridad.tb_permiso (

    codigo,

    nombre

)

VALUES

(
    'CORE.INSTITUCION.CONSULTAR',
    'Consultar configuracion institucional'
),

(
    'CORE.INSTITUCION.CONFIGURAR',
    'Modificar configuracion institucional'
),

(
    'SEGURIDAD.USUARIOS.CONSULTAR',
    'Consultar usuarios internos'
),

(
    'SEGURIDAD.USUARIOS.HABILITAR',
    'Habilitar usuarios internos'
),

(
    'SEGURIDAD.USUARIOS.DESHABILITAR',
    'Deshabilitar usuarios internos'
),

(
    'SEGURIDAD.ROLES.CONSULTAR',
    'Consultar roles y permisos'
),

(
    'SEGURIDAD.ROLES.ASIGNAR',
    'Asignar roles a usuarios'
),

(
    'SEGURIDAD.ROLES.REVOCAR',
    'Revocar roles de usuarios'
),

(
    'SEGURIDAD.CREDENCIALES.REVOCAR',
    'Revocar credenciales locales'
),

(
    'SEGURIDAD.TOTP.REVOCAR',
    'Revocar autenticadores TOTP'
),

(
    'SEGURIDAD.AUDITORIA.CONSULTAR',
    'Consultar eventos de seguridad'
),

(
    'SEGURIDAD.CONTINGENCIA.ACCEDER',
    'Utilizar autenticacion local de contingencia'
);


-- =====================================================
-- 9. PERMISOS DEL ADMINISTRADOR INSTITUCIONAL
--
-- Asignacion explicita, sin comodines.
-- El acceso de contingencia se concede por separado.
-- =====================================================

INSERT INTO seguridad.tb_rol_permiso (

    rol_id,

    permiso_id

)

SELECT

    r.id,

    p.id

FROM seguridad.tb_rol r

CROSS JOIN seguridad.tb_permiso p

WHERE r.codigo = 'ADMINISTRADOR_INSTITUCIONAL'

  AND p.codigo IN (

    'CORE.INSTITUCION.CONSULTAR',

    'CORE.INSTITUCION.CONFIGURAR',

    'SEGURIDAD.USUARIOS.CONSULTAR',

    'SEGURIDAD.USUARIOS.HABILITAR',

    'SEGURIDAD.USUARIOS.DESHABILITAR',

    'SEGURIDAD.ROLES.CONSULTAR',

    'SEGURIDAD.ROLES.ASIGNAR',

    'SEGURIDAD.ROLES.REVOCAR',

    'SEGURIDAD.CREDENCIALES.REVOCAR',

    'SEGURIDAD.TOTP.REVOCAR',

    'SEGURIDAD.AUDITORIA.CONSULTAR'
);


-- =====================================================
-- 10. PERMISO ESPECIFICO DE CONTINGENCIA
-- =====================================================

INSERT INTO seguridad.tb_rol_permiso (

    rol_id,

    permiso_id

)

SELECT

    r.id,

    p.id

FROM seguridad.tb_rol r

CROSS JOIN seguridad.tb_permiso p

WHERE r.codigo = 'ACCESO_CONTINGENCIA'

  AND p.codigo = 'SEGURIDAD.CONTINGENCIA.ACCEDER';


-- =====================================================
-- 11. VERIFICAR CATALOGOS INICIALES
-- =====================================================

DO $migration$

BEGIN

    IF (SELECT COUNT(*) FROM seguridad.tb_rol) <> 2 THEN

        RAISE EXCEPTION
            'Catalogo inicial de roles incorrecto';

    END IF;


    IF (SELECT COUNT(*) FROM seguridad.tb_permiso) <> 12 THEN

        RAISE EXCEPTION
            'Catalogo inicial de permisos incorrecto';

    END IF;


    IF (
        SELECT COUNT(*)
        FROM seguridad.tb_rol_permiso
    ) <> 12 THEN

        RAISE EXCEPTION
            'Asignacion inicial de permisos incorrecta';

    END IF;


    IF EXISTS (
        SELECT 1
        FROM seguridad.tb_usuario_rol
    ) THEN

        RAISE EXCEPTION
            'Existen asignaciones de roles inesperadas';

    END IF;

END;

$migration$;


-- =====================================================
-- 12. SEGURIDAD
-- =====================================================

REVOKE ALL ON TABLE

    seguridad.tb_rol,

    seguridad.tb_permiso,

    seguridad.tb_rol_permiso,

    seguridad.tb_usuario_rol

FROM PUBLIC;


REVOKE ALL ON SEQUENCE

    seguridad.tb_rol_id_seq,

    seguridad.tb_permiso_id_seq,

    seguridad.tb_usuario_rol_id_seq

FROM PUBLIC;


-- =====================================================
-- 13. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_rol IS

    'Catalogo de roles institucionales y roles del sistema';


COMMENT ON TABLE seguridad.tb_permiso IS

    'Catalogo de operaciones autorizables mediante RBAC';


COMMENT ON TABLE seguridad.tb_rol_permiso IS

    'Permisos concedidos a cada rol';


COMMENT ON TABLE seguridad.tb_usuario_rol IS

    'Historial de asignaciones y revocaciones de roles por usuario';


COMMENT ON COLUMN seguridad.tb_rol.es_sistema IS

    'Identifica roles reservados cuya administracion requiere reglas especiales';


COMMENT ON COLUMN seguridad.tb_permiso.codigo IS

    'Codigo estable con formato MODULO.RECURSO.OPERACION';


COMMENT ON COLUMN seguridad.tb_usuario_rol.revocado_en IS

    'NULL indica asignacion vigente; una fecha indica revocacion';


COMMENT ON COLUMN seguridad.tb_usuario_rol.correlacion_asignacion_id IS

    'Correlacion de la operacion auditada de asignacion';


COMMENT ON COLUMN seguridad.tb_usuario_rol.correlacion_revocacion_id IS

    'Correlacion de la operacion auditada de revocacion';
