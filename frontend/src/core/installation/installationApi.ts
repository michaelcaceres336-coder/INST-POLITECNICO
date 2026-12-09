export interface InstallationSnapshot {
  application: string
  installationStatus: string
  recoveryStatus: string
  poolStatus: string
  schemaStatus: string
  state: string
}

export interface PostgresConnection {
  host: string
  port: number
  database: string
  username: string
  password: string
}

export type SetupResult =
  | 'ok'
  | 'invalid'
  | 'unauthorized'
  | 'unavailable'
  | 'connection'
  | 'storage'
  | 'unknown'

function isInstallationSnapshot(
  value: unknown,
): value is InstallationSnapshot {
  if (typeof value !== 'object' || value === null) {
    return false
  }

  const data = value as Record<string, unknown>

  return (
    data.application === 'APP_POLI V2' &&
    typeof data.installationStatus === 'string' &&
    typeof data.recoveryStatus === 'string' &&
    typeof data.poolStatus === 'string' &&
    typeof data.schemaStatus === 'string' &&
    typeof data.state === 'string'
  )
}

export async function getInstallationState(
  signal: AbortSignal,
): Promise<InstallationSnapshot> {
  const response = await fetch(
    '/api/core/installation/state',
    {
      method: 'GET',
      signal,
      cache: 'no-store',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
      },
    },
  )

  if (!response.ok) {
    throw new Error('Servicio no disponible')
  }

  const data: unknown = await response.json()

  if (!isInstallationSnapshot(data)) {
    throw new Error('Respuesta no valida')
  }

  return data
}

async function sendSetupRequest(
  endpoint: 'test-connection' | 'initialize',
  token: string,
  body: unknown,
): Promise<SetupResult> {
  const controller = new AbortController()

  const timeout = window.setTimeout(() => {
    controller.abort()
  }, 30000)

  try {
    const response = await fetch(
      `/api/core/installation/${endpoint}`,
      {
        method: 'POST',
        signal: controller.signal,
        cache: 'no-store',
        redirect: 'error',
        credentials: 'omit',

        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },

        body: JSON.stringify(body),
      },
    )

    switch (response.status) {
      case 400:
        return 'invalid'

      case 401:
      case 403:
        return 'unauthorized'

      case 409:
        return 'unavailable'

      case 422:
        return 'connection'

      case 503:
        return 'storage'
    }

    const expectedCode =
      endpoint === 'initialize' ? 201 : 200

    const expectedStatus =
      endpoint === 'initialize'
        ? 'CONFIGURACION_GUARDADA'
        : 'CONEXION_VERIFICADA'

    if (response.status !== expectedCode) {
      return 'unknown'
    }

    const data: unknown = await response.json()

    if (
      typeof data === 'object' &&
      data !== null &&
      'status' in data &&
      data.status === expectedStatus
    ) {
      return 'ok'
    }

    return 'unknown'
  } catch {
    return 'unknown'
  } finally {
    window.clearTimeout(timeout)
  }
}

export function testConnection(
  connection: PostgresConnection,
  token: string,
): Promise<SetupResult> {
  return sendSetupRequest(
    'test-connection',
    token,
    connection,
  )
}

export function initializeInstallation(
  connection: PostgresConnection,
  confirmedDatabase: string,
  token: string,
): Promise<SetupResult> {
  return sendSetupRequest(
    'initialize',
    token,
    {
      connection,
      confirmedDatabase,
    },
  )
}