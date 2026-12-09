
-- =====================================================
-- APP_POLI V2
-- Migracion: V7
-- Modulo: SEGURIDAD
-- Descripcion: Retirar sistema de llaves largas
--
-- Nuevo modelo:
-- Microsoft 365
-- Credenciales locales
-- Autenticacion TOTP
-- =====================================================


-- =====================================================
-- 1. BLOQUEAR TABLAS DURANTE LA MIGRACION
-- =====================================================

LOCK TABLE

    seguridad.tb_evento_llave,

    seguridad.tb_llave_acceso

IN ACCESS EXCLUSIVE MODE;


-- =====================================================
-- 2. VERIFICAR QUE NO EXISTAN DATOS
-- =====================================================

DO $migration$

BEGIN

    IF NOT EXISTS (

        SELECT 1

        FROM core.tb_instalacion

        WHERE id = 1

          AND estado = 'PENDIENTE_CONFIGURACION'

    ) THEN

        RAISE EXCEPTION
            'La instalacion no se encuentra en configuracion inicial';

    END IF;


    IF EXISTS (

        SELECT 1

        FROM seguridad.tb_evento_llave

    ) THEN

        RAISE EXCEPTION
            'Existen eventos de llaves. Migracion cancelada';

    END IF;


    IF EXISTS (

        SELECT 1

        FROM seguridad.tb_llave_acceso

    ) THEN

        RAISE EXCEPTION
            'Existen llaves registradas. Migracion cancelada';

    END IF;

END;

$migration$;


-- =====================================================
-- 3. RETIRAR TABLA DE AUDITORIA DE LLAVES
-- =====================================================

DROP TABLE seguridad.tb_evento_llave RESTRICT;


-- =====================================================
-- 4. RETIRAR TABLA DE LLAVES
-- =====================================================

DROP TABLE seguridad.tb_llave_acceso RESTRICT;
