
import { useEffect, useState } from 'react'

import AppShell from './components/AppShell'
import StatusCard from './components/StatusCard'

import type {
  StatusCardContent,
} from './components/StatusCard'

import InstallationWizard from
  './core/installation/InstallationWizard'

import InstitutionSetupWizard from
  './core/institution/InstitutionSetupWizard'

import {
  getInstallationState,
} from './core/installation/installationApi'

import type {
  InstallationSnapshot,
} from './core/installation/installationApi'

import {
  getSchemaScreen,
  getSchemaLabel,
} from './core/installation/schemaPresentation'


// =====================================================
// CONFIGURACION DEL MONITOREO
// =====================================================

const REFRESH_INTERVAL = 15000

const REQUEST_TIMEOUT = 8000


// =====================================================
// PANTALLA DE ERROR DE CONFIGURACION
// =====================================================

const configurationError: StatusCardContent = {

  title: 'Necesitamos revisar el sistema',

  description:
    'Encontramos un problema en la configuración.',

  detail:
    'Comunícate con el administrador. No elimines archivos ni vuelvas a instalar el sistema.',

  tone: 'error',

  icon: '!',
}


// =====================================================
// PANTALLAS DE ESTADO
// =====================================================

const screens: Record<string, StatusCardContent> = {

  CARGANDO: {

    title: 'Bienvenido a APP_POLI',

    description:
      'Estamos preparando el sistema.',

    detail:
      'Comprobando la configuración...',

    tone: 'neutral',

    icon: '…',
  },

  CONEXION_DISPONIBLE: {

    title: '¡Bienvenido a APP_POLI!',

    description:
      'La conexión con el servidor de datos está disponible.',

    detail:
      'El acceso con tu cuenta institucional estará disponible próximamente.',

    tone: 'success',

    icon: '✓',
  },

  CONEXION_VERIFICADA_AL_ARRANQUE: {

    title: '¡Bienvenido a APP_POLI!',

    description:
      'La conexión fue verificada al iniciar el sistema.',

    detail:
      'La supervisión continua todavía no está disponible.',

    tone: 'success',

    icon: '✓',
  },

  PENDIENTE_VALIDACION: {

    title: 'Comprobando configuración',

    description:
      'El sistema tiene una configuración guardada que debe verificarse.',

    detail:
      'Si este mensaje continúa, solicita ayuda al administrador.',

    tone: 'warning',

    icon: '!',
  },

  ERROR_CONEXION: {

    title: 'Conexión interrumpida',

    description:
      'En este momento no podemos acceder al servidor de datos.',

    detail:
      'Tu configuración se conserva. Si la supervisión está habilitada, intentaremos recuperar la conexión automáticamente.',

    tone: 'warning',

    icon: '!',
  },

  ERROR_BOVEDA: {

    title: 'Configuración no disponible',

    description:
      'No pudimos recuperar la configuración protegida.',

    detail:
      'Comunícate con el administrador del sistema.',

    tone: 'error',

    icon: '!',
  },

  BOVEDA_BLOQUEADA: {

    title: 'Configuración bloqueada',

    description:
      'La configuración necesita una revisión de seguridad.',

    detail:
      'Solicita ayuda al administrador.',

    tone: 'warning',

    icon: '!',
  },

  ERROR_CONFIGURACION: configurationError,

  SERVICIO_NO_DISPONIBLE: {

    title: 'Servicio no disponible',

    description:
      'No pudimos comunicarnos con APP_POLI.',

    detail:
      'Volveremos a comprobar la disponibilidad automáticamente.',

    tone: 'error',

    icon: '!',
  },
}


// =====================================================
// ETIQUETAS DEL POOL POSTGRESQL
// =====================================================

const poolLabels: Record<string, string> = {

  NO_INICIADO:
    'Preparando conexión',

  DESHABILITADO:
    'Supervisión deshabilitada',

  PENDIENTE_RECUPERACION:
    'Pendiente de recuperación',

  DISPONIBLE:
    'Conexión disponible',

  NO_DISPONIBLE:
    'Conexión no disponible',

  DETENIDO:
    'Servicio detenido',
}


// =====================================================
// COMPONENTE PRINCIPAL
// =====================================================

function App() {

  const [state, setState] =
    useState('CARGANDO')

  const [snapshot, setSnapshot] =
    useState<InstallationSnapshot | null>(null)

  const [attempt, setAttempt] =
    useState(0)


  // ===================================================
  // MONITOREO DEL ESTADO DEL BACKEND
  // ===================================================

  useEffect(() => {

    let active = true

    let timer: number | undefined

    let currentRequest:
      AbortController | undefined


    async function loadState() {

      const controller =
        new AbortController()

      currentRequest = controller

      let shouldPoll = true

      const timeout = window.setTimeout(() => {

        controller.abort()

      }, REQUEST_TIMEOUT)


      try {

        const result =
          await getInstallationState(
            controller.signal,
          )

        if (!active) {

          return
        }

        setSnapshot(result)

        setState(result.state)


        // No interrumpir el asistente tecnico
        // de instalacion de PostgreSQL.

        shouldPoll = !(

          result.state === 'SIN_CONFIGURAR'

          && result.installationStatus ===
            'SIN_CONFIGURAR'
        )

      } catch {

        if (active) {

          setSnapshot(null)

          setState(
            'SERVICIO_NO_DISPONIBLE'
          )
        }

      } finally {

        window.clearTimeout(timeout)

        if (active && shouldPoll) {

          timer = window.setTimeout(() => {

            void loadState()

          }, REFRESH_INTERVAL)
        }
      }
    }


    void loadState()


    return () => {

      active = false

      window.clearTimeout(timer)

      currentRequest?.abort()
    }

  }, [attempt])


  // ===================================================
  // REINTENTAR CONEXION
  // ===================================================

  function retry() {

    setState('CARGANDO')

    setSnapshot(null)

    setAttempt(
      previous => previous + 1
    )
  }


  // ===================================================
  // SELECCIONAR PANTALLA DE ESTADO
  // ===================================================

  const screen =

    state === 'CONEXION_DISPONIBLE'
      && snapshot

      ? getSchemaScreen(
          snapshot.schemaStatus
        )

      : Object.hasOwn(screens, state)

        ? screens[state]

        : configurationError


  const loading =
    state === 'CARGANDO'


  // ===================================================
  // ASISTENTE TECNICO DE INSTALACION
  // ===================================================

  const requiresInstallation =

    state === 'SIN_CONFIGURAR'

    && snapshot?.installationStatus ===
      'SIN_CONFIGURAR'


  // ===================================================
  // ASISTENTE DE CONFIGURACION INSTITUCIONAL
  // ===================================================

  const requiresInstitutionSetup =

    state === 'CONEXION_DISPONIBLE'

    && snapshot?.poolStatus ===
      'DISPONIBLE'

    && snapshot?.schemaStatus ===
      'PENDIENTE_CONFIGURACION'


  // ===================================================
  // INTERFAZ PRINCIPAL
  // ===================================================

  return (

    <AppShell>

      {requiresInstallation ? (

        <InstallationWizard
          onExit={retry}
        />

      ) : requiresInstitutionSetup ? (

        <InstitutionSetupWizard />

      ) : (

        <StatusCard

          content={screen}

          loading={loading}

          onRetry={retry}

          technicalDetails={

            snapshot ? (

              <>

                <dl className="technical-data">

                  <dt>Backend</dt>

                  <dd>Disponible</dd>


                  <dt>Conexión PostgreSQL</dt>

                  <dd>

                    {Object.hasOwn(

                      poolLabels,

                      snapshot.poolStatus,

                    )

                      ? poolLabels[
                          snapshot.poolStatus
                        ]

                      : snapshot.poolStatus}
                  </dd>


                  <dt>Estado de configuración</dt>

                  <dd>
                    {snapshot.installationStatus}
                  </dd>


                  <dt>Recuperación al iniciar</dt>

                  <dd>

                    {snapshot.recoveryStatus ===
                      'CONEXION_VERIFICADA'

                      ? 'Conexión verificada'

                      : snapshot.recoveryStatus}
                  </dd>


                  <dt>
                    Última verificación de estructura
                  </dt>

                  <dd>

                    {getSchemaLabel(
                      snapshot.schemaStatus
                    )}

                  </dd>


                  <dt>
                    Configuración institucional
                  </dt>

                  <dd>

                    {snapshot.poolStatus !==
                      'DISPONIBLE'

                      ? 'No disponible'

                      : snapshot.schemaStatus ===
                        'PENDIENTE_CONFIGURACION'

                        ? 'Pendiente'

                        : snapshot.schemaStatus ===
                          'CONFIGURADA'

                          ? 'Registrada'

                          : 'Sin confirmar'}
                  </dd>


                  <dt>Estado consolidado</dt>

                  <dd>
                    {snapshot.state}
                  </dd>

                </dl>


                <p className="technical-note">

                  El estado se actualiza
                  automáticamente. La conexión
                  disponible no implica que
                  la estructura de la base de
                  datos esté instalada.

                </p>

              </>

            ) : undefined
          }
        />
      )}

    </AppShell>
  )
}

export default App
