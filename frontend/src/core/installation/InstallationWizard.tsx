import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'

import {
  testConnection,
  initializeInstallation,
} from './installationApi'

import type {
  PostgresConnection,
  SetupResult,
} from './installationApi'

import './installation.css'

interface InstallationWizardProps {
  onExit: () => void
}

type ConnectionDraft =
  Omit<PostgresConnection, 'port'> & {
    port: string
  }

const initialConnection: ConnectionDraft = {
  host: '',
  port: '5432',
  database: '',
  username: '',
  password: '',
}

const steps = [
  'Bienvenida',
  'Conexion',
  'Confirmar',
  'Finalizar',
]

const messages: Record<SetupResult, string> = {
  ok: '',

  invalid:
    'Revisa los datos ingresados. El servidor y la base de datos deben estar autorizados.',

  unauthorized:
    'El código de instalación no es válido, ha vencido o la instalación está deshabilitada.',

  unavailable:
    'La instalación ya no está disponible. Consulta el estado del sistema.',

  connection:
    'No pudimos conectarnos. Revisa los datos y la disponibilidad del servidor.',

  storage:
    'No pudimos confirmar el almacenamiento seguro. Solicita ayuda al administrador.',

  unknown:
    'No recibimos una respuesta válida del sistema.',
}

export default function InstallationWizard({
  onExit,
}: InstallationWizardProps) {
  const [step, setStep] = useState(0)
  const [token, setToken] = useState('')

  const [draft, setDraft] =
    useState<ConnectionDraft>({
      ...initialConnection,
    })

  const [confirmation, setConfirmation] =
    useState('')

  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [blocked, setBlocked] = useState(false)

  const heading = useRef<HTMLHeadingElement>(null)
  const inFlight = useRef(false)

  useEffect(() => {
    heading.current?.focus()
  }, [step, blocked])

  function update(
    field: keyof ConnectionDraft,
    value: string,
  ) {
    setDraft(previous => ({
      ...previous,
      [field]: value,
    }))

    setMessage('')
  }

  function connection(): PostgresConnection {
    return {
      ...draft,
      host: draft.host.trim(),
      database: draft.database.trim(),
      username: draft.username.trim(),
      port: Number(draft.port),
    }
  }

  function clearSecrets() {
    setToken('')
    setConfirmation('')

    setDraft(previous => ({
      ...previous,
      password: '',
    }))
  }

  function handleFailure(
    result: SetupResult,
    saving: boolean,
  ) {
    setMessage(messages[result])

    if (result === 'unauthorized') {
      clearSecrets()
      setStep(0)
      return
    }

    if (
      result === 'unavailable' ||
      (
        saving &&
        (result === 'storage' ||
          result === 'unknown')
      )
    ) {
      clearSecrets()
      setBlocked(true)
    }
  }

  function begin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (!/^[0-9a-f]{64}$/.test(token)) {
      setMessage(
        'Introduce el código de instalación completo.',
      )

      return
    }

    setMessage('')
    setStep(1)
  }

  async function verify(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()

    if (inFlight.current) {
      return
    }

    inFlight.current = true
    setBusy(true)
    setMessage('')

    try {
      const result = await testConnection(
        connection(),
        token,
      )

      if (result === 'ok') {
        setConfirmation('')
        setStep(2)
      } else {
        handleFailure(result, false)
      }
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  async function save(
    event: FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()

    if (
      inFlight.current ||
      blocked ||
      confirmation !== connection().database
    ) {
      return
    }

    inFlight.current = true
    setBusy(true)
    setMessage('')

    try {
      const result = await initializeInstallation(
        connection(),
        confirmation,
        token,
      )

      if (result === 'ok') {
        clearSecrets()
        setStep(3)
      } else {
        handleFailure(result, true)
      }
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  function back() {
    if (busy) {
      return
    }

    setMessage('')
    setConfirmation('')
    setStep(previous => Math.max(0, previous - 1))
  }

  const errorMessage = message ? (
    <p className="wizard-error" role="alert">
      {message}
    </p>
  ) : null

  return (
    <section
      className="welcome-card installation-wizard"
      aria-labelledby="wizard-title"
      aria-busy={busy}
    >
      <ol className="wizard-progress">
        {steps.map((name, index) => (
          <li
            key={name}
            className={
              index === step
                ? 'active'
                : index < step
                  ? 'complete'
                  : ''
            }
            aria-current={
              index === step ? 'step' : undefined
            }
          >
            <span>
              {index < step ? '✓' : index + 1}
            </span>

            <small>{name}</small>
          </li>
        ))}
      </ol>

      <div className="separator" />

      {blocked ? (
        <>
          <h1
            id="wizard-title"
            ref={heading}
            tabIndex={-1}
          >
            Necesitamos comprobar el sistema
          </h1>

          {errorMessage}

          <p className="description">
            No repitas la instalación sin comprobar
            primero el estado y solicitar una revisión.
            La configuración podría haberse guardado.
          </p>

          <button
            type="button"
            className="primary-button"
            onClick={onExit}
          >
            Consultar estado
          </button>
        </>
      ) : step === 0 ? (
        <form onSubmit={begin}>
          <h1
            id="wizard-title"
            ref={heading}
            tabIndex={-1}
          >
            Configuremos APP_POLI
          </h1>

          <p className="description">
            Te guiaremos paso a paso para preparar
            el sistema de tu institución.
          </p>

          <div className="wizard-note">
            Necesitarás los datos de conexión al
            servidor y un código de instalación
            proporcionado por el administrador.
          </div>

          <label className="wizard-field">
            <span>Código de instalación</span>

            <input
              type="password"
              value={token}
              onChange={event =>
                setToken(event.target.value.trim())
              }
              autoComplete="off"
              spellCheck={false}
              maxLength={64}
              required
            />

            <small>
              Introduce el código temporal de
              64 caracteres.
            </small>
          </label>

          {errorMessage}

          <div className="wizard-actions">
            <button
              type="button"
              className="wizard-secondary"
              onClick={onExit}
            >
              Consultar estado
            </button>

            <button
              type="submit"
              className="primary-button"
            >
              Comenzar
            </button>
          </div>
        </form>
      ) : step === 1 ? (
        <form onSubmit={verify} autoComplete="off">
          <h1
            id="wizard-title"
            ref={heading}
            tabIndex={-1}
          >
            Conectemos con el servidor
          </h1>

          <p className="description">
            Completa los datos proporcionados por
            el responsable de informática.
          </p>

          <fieldset disabled={busy}>
            <div className="wizard-fields">

              <label className="wizard-field">
                <span>Servidor</span>

                <input
                  value={draft.host}
                  onChange={event =>
                    update('host', event.target.value)
                  }
                  placeholder="Ejemplo: BD"
                  maxLength={253}
                  spellCheck={false}
                  required
                />

                <small>
                  Nombre o dirección del servidor.
                </small>
              </label>

              <label className="wizard-field">
                <span>Puerto</span>

                <input
                  type="number"
                  min={1}
                  max={65535}
                  step={1}
                  value={draft.port}
                  onChange={event =>
                    update('port', event.target.value)
                  }
                  required
                />

                <small>
                  PostgreSQL normalmente utiliza 5432.
                </small>
              </label>

              <label className="wizard-field">
                <span>Base de datos</span>

                <input
                  value={draft.database}
                  onChange={event =>
                    update(
                      'database',
                      event.target.value,
                    )
                  }
                  maxLength={63}
                  placeholder="Nombre de la base"
                  spellCheck={false}
                  required
                />

                <small>
                  Base destinada a APP_POLI.
                </small>
              </label>

              <label className="wizard-field">
                <span>Usuario</span>

                <input
                  value={draft.username}
                  onChange={event =>
                    update(
                      'username',
                      event.target.value,
                    )
                  }
                  maxLength={63}
                  spellCheck={false}
                  required
                />

                <small>
                  Cuenta autorizada de PostgreSQL.
                </small>
              </label>

            </div>

            <label className="wizard-field">
              <span>Contraseña</span>

              <input
                type="password"
                value={draft.password}
                onChange={event =>
                  update(
                    'password',
                    event.target.value,
                  )
                }
                autoComplete="new-password"
                maxLength={4096}
                required
              />

              <small>
                Se utilizará para verificar la conexión.
              </small>
            </label>
          </fieldset>

          {errorMessage}

          <div className="wizard-actions">
            <button
              type="button"
              className="wizard-secondary"
              onClick={back}
              disabled={busy}
            >
              Anterior
            </button>

            <button
              type="submit"
              className="primary-button"
              disabled={busy}
            >
              {busy
                ? 'Verificando...'
                : 'Verificar conexión'}
            </button>
          </div>
        </form>
      ) : step === 2 ? (
        <form onSubmit={save}>
          <div className="wizard-success">
            ✓ Conexión verificada
          </div>

          <h1
            id="wizard-title"
            ref={heading}
            tabIndex={-1}
          >
            Confirma la configuración
          </h1>

          <p className="description">
            Comprueba los datos antes de guardarlos.
          </p>

          <dl className="wizard-summary">
            <dt>Servidor</dt>
            <dd>{connection().host}</dd>

            <dt>Puerto</dt>
            <dd>{connection().port}</dd>

            <dt>Base de datos</dt>
            <dd>{connection().database}</dd>

            <dt>Usuario</dt>
            <dd>{connection().username}</dd>
          </dl>

          <label className="wizard-field">
            <span>Confirma el nombre de la base</span>

            <input
              value={confirmation}
              onChange={event =>
                setConfirmation(event.target.value)
              }
              spellCheck={false}
              autoComplete="off"
              disabled={busy}
              maxLength={63}
              required
            />

            <small>
              Escribe exactamente:
              {' '}{connection().database}
            </small>
          </label>

          <div className="wizard-note">
            Las credenciales se guardarán de forma
            cifrada en el servidor de APP_POLI.
          </div>

          {errorMessage}

          <div className="wizard-actions">
            <button
              type="button"
              className="wizard-secondary"
              onClick={back}
              disabled={busy}
            >
              Anterior
            </button>

            <button
              type="submit"
              className="primary-button"
              disabled={
                busy ||
                confirmation !== connection().database
              }
            >
              {busy
                ? 'Guardando...'
                : 'Guardar configuración'}
            </button>
          </div>
        </form>
      ) : (
        <div className="wizard-final">
          <div
            className="status-icon success"
            aria-hidden="true"
          >
            ✓
          </div>

          <h1
            id="wizard-title"
            ref={heading}
            tabIndex={-1}
          >
            ¡Configuración guardada!
          </h1>

          <p className="description">
            Los datos de conexión se almacenaron
            de forma segura.
          </p>

          <p className="detail">
            El administrador deberá reiniciar el
            servicio para verificar la configuración
            y continuar.
          </p>

          <button
            type="button"
            className="primary-button"
            onClick={onExit}
          >
            Consultar estado
          </button>
        </div>
      )}
    </section>
  )
}