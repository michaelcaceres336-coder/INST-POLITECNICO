
-- =====================================================
-- APP_POLI V2
-- Migracion: V11
-- Modulo: SEGURIDAD
-- Descripcion: Identidad persistente de claves TOTP
-- =====================================================


-- =====================================================
-- 1. VALIDAR CONDICIONES DE MIGRACION
--
-- Esta migracion corresponde a instalaciones nuevas
-- que todavia no tienen autenticadores registrados.
--
-- No se permite inventar identidades criptograficas
-- para autenticadores previamente existentes.
-- =====================================================

DO $migration$

BEGIN

    PERFORM 1

    FROM core.tb_instalacion

    WHERE id = 1

      AND estado = 'PENDIENTE_CONFIGURACION'

    FOR UPDATE;

    IF NOT FOUND THEN

        RAISE EXCEPTION
            'La instalacion no admite vinculacion inicial de claves';

    END IF;

END;

$migration$;


LOCK TABLE seguridad.tb_autenticador_totp

IN SHARE ROW EXCLUSIVE MODE;


DO $migration$

BEGIN

    IF EXISTS (

        SELECT 1

        FROM seguridad.tb_autenticador_totp

    ) THEN

        RAISE EXCEPTION
            'Existen autenticadores TOTP sin identidad criptografica registrada';

    END IF;

END;

$migration$;


-- =====================================================
-- 2. REGISTRO DE IDENTIDAD CRIPTOGRAFICA
--
-- No contiene claves AES ni secretos TOTP.
--
-- Cada version identifica una clave criptografica
-- externa a PostgreSQL.
-- =====================================================

CREATE TABLE seguridad.tb_clave_totp (

    version_clave INTEGER NOT NULL,

    uuid_instalacion UUID NOT NULL,

    esquema_verificador VARCHAR(30) NOT NULL
        DEFAULT 'HMAC_SHA256_V1',

    verificador BYTEA NOT NULL,

    registrada_en TIMESTAMPTZ NOT NULL
        DEFAULT pg_catalog.clock_timestamp(),

    usuario_bd TEXT NOT NULL
        DEFAULT SESSION_USER,


    -- =================================================
    -- CLAVE PRIMARIA
    -- =================================================

    CONSTRAINT pk_clave_totp

        PRIMARY KEY (
            version_clave
        ),


    -- =================================================
    -- RELACION CON LA INSTALACION
    -- =================================================

    CONSTRAINT fk_clave_totp_instalacion

        FOREIGN KEY (
            uuid_instalacion
        )

        REFERENCES core.tb_instalacion (
            uuid_instalacion
        )

        ON DELETE RESTRICT

        ON UPDATE RESTRICT,


    -- =================================================
    -- VERSION POSITIVA
    -- =================================================

    CONSTRAINT ck_clave_totp_version

        CHECK (
            version_clave >= 1
        ),


    -- =================================================
    -- ESQUEMA CRIPTOGRAFICO ADMITIDO
    -- =================================================

    CONSTRAINT ck_clave_totp_esquema

        CHECK (
            esquema_verificador = 'HMAC_SHA256_V1'
        ),


    -- =================================================
    -- LONGITUD DEL VERIFICADOR
    -- =================================================

    CONSTRAINT ck_clave_totp_verificador

        CHECK (
            OCTET_LENGTH(verificador) = 32
        )
);


-- =====================================================
-- 3. RELACION ENTRE AUTENTICADOR Y CLAVE REGISTRADA
--
-- Impide registrar autenticadores que hagan referencia
-- a versiones de clave inexistentes.
--
-- La identidad criptografica no puede eliminarse
-- mientras exista una referencia.
-- =====================================================

ALTER TABLE seguridad.tb_autenticador_totp

ADD CONSTRAINT fk_autenticador_totp_clave

FOREIGN KEY (
    version_clave
)

REFERENCES seguridad.tb_clave_totp (
    version_clave
)

ON DELETE RESTRICT

ON UPDATE RESTRICT;


-- =====================================================
-- 4. PROTEGER IDENTIDADES REGISTRADAS
--
-- Una version registrada no puede sobrescribirse.
--
-- Una futura rotacion debe registrar una version nueva,
-- no reemplazar la identidad de una version anterior.
-- =====================================================

CREATE FUNCTION seguridad.fn_clave_totp_inmutable()

RETURNS TRIGGER

LANGUAGE plpgsql

SET search_path = pg_catalog

AS $function$

BEGIN

    RAISE EXCEPTION USING

        ERRCODE = '55000',

        MESSAGE =
            'La identidad criptografica TOTP no puede modificarse ni eliminarse';

END;

$function$;


CREATE TRIGGER trg_clave_totp_inmutable

BEFORE UPDATE OR DELETE OR TRUNCATE

ON seguridad.tb_clave_totp

FOR EACH STATEMENT

EXECUTE FUNCTION seguridad.fn_clave_totp_inmutable();


-- =====================================================
-- 5. SEGURIDAD
-- =====================================================

REVOKE ALL

ON TABLE seguridad.tb_clave_totp

FROM PUBLIC;


REVOKE ALL

ON FUNCTION seguridad.fn_clave_totp_inmutable()

FROM PUBLIC;


-- =====================================================
-- 6. DOCUMENTACION
-- =====================================================

COMMENT ON TABLE seguridad.tb_clave_totp IS

    'Registro persistente de identidades de claves criptograficas TOTP externas a PostgreSQL';


COMMENT ON COLUMN seguridad.tb_clave_totp.version_clave IS

    'Version permanente de la clave AES utilizada para proteger secretos TOTP';


COMMENT ON COLUMN seguridad.tb_clave_totp.uuid_instalacion IS

    'Identidad de la instalacion asociada a la clave';


COMMENT ON COLUMN seguridad.tb_clave_totp.esquema_verificador IS

    'Formato de verificacion criptografica de identidad de clave';


COMMENT ON COLUMN seguridad.tb_clave_totp.verificador IS

    'Resultado HMAC-SHA256 vinculado a la instalacion y version; no contiene la clave AES original';


COMMENT ON COLUMN seguridad.tb_clave_totp.registrada_en IS

    'Fecha y hora de registro de la identidad criptografica';


COMMENT ON COLUMN seguridad.tb_clave_totp.usuario_bd IS

    'Usuario de base de datos que realizo el registro';


COMMENT ON CONSTRAINT fk_autenticador_totp_clave

ON seguridad.tb_autenticador_totp IS

    'Exige que la version criptografica del autenticador se encuentre previamente registrada';


COMMENT ON FUNCTION seguridad.fn_clave_totp_inmutable() IS

    'Impide modificar, eliminar o truncar las identidades criptograficas registradas';
