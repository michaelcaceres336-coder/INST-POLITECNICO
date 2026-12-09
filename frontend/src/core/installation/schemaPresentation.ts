import type {
  StatusCardContent,
} from '../../components/StatusCard'

const screens: Record<string, StatusCardContent> = {
  NO_VERIFICADA: {
    title: 'Preparando APP_POLI',
    description:
      'La conexión está disponible. Estamos comprobando la estructura de datos.',
    detail:
      'El estado se actualizará automáticamente.',
    tone: 'neutral',
    icon: '…',
  },

  SIN_CONEXION: {
    title: 'Comprobando el sistema',
    description:
      'Estamos esperando la verificación de la estructura.',
    detail:
      'No necesitas volver a configurar la conexión.',
    tone: 'neutral',
    icon: '…',
  },

  DESHABILITADA: {
    title: 'Verificación deshabilitada',
    description:
      'PostgreSQL está conectado, pero la estructura aún no se ha verificado.',
    detail:
      'Solicita una revisión al administrador.',
    tone: 'warning',
    icon: '!',
  },

  SIN_ESTRUCTURA: {
    title: 'Instalación pendiente',
    description:
      'La conexión funciona, pero la base todavía no contiene la estructura de APP_POLI.',
    detail:
      'El administrador deberá autorizar la instalación inicial.',
    tone: 'warning',
    icon: '!',
  },

  PENDIENTE_MIGRACION: {
    title: 'Actualización pendiente',
    description:
      'Existen nuevas versiones de la estructura de datos.',
    detail:
      'El administrador deberá autorizar su instalación.',
    tone: 'warning',
    icon: '!',
  },

  PENDIENTE_CONFIGURACION: {
    title: '¡Preparemos tu institución!',
    description:
      'La estructura inicial de APP_POLI está instalada correctamente.',
    detail:
      'El siguiente paso será configurar los datos institucionales y el acceso administrativo.',
    tone: 'success',
    icon: '✓',
  },

  CONFIGURADA: {
    title: '¡Bienvenido a APP_POLI!',
    description:
      'La estructura y el registro de instalación fueron validados.',
    detail:
      'El acceso institucional estará disponible cuando se complete la configuración de seguridad.',
    tone: 'success',
    icon: '✓',
  },

  ERROR_ESTRUCTURA: {
    title: 'La estructura necesita revisión',
    description:
      'Encontramos una incompatibilidad en la base de datos.',
    detail:
      'Comunícate con el administrador. No reinstales ni elimines tablas.',
    tone: 'error',
    icon: '!',
  },

  ERROR_VERIFICACION: {
    title: 'No pudimos verificar la estructura',
    description:
      'El sistema no pudo completar la comprobación de la base de datos.',
    detail:
      'Intentaremos verificarla nuevamente.',
    tone: 'warning',
    icon: '!',
  },
}

const labels: Record<string, string> = {
  NO_VERIFICADA: 'Pendiente de verificación',
  DESHABILITADA: 'Verificación deshabilitada',
  SIN_CONEXION: 'Sin conexión',
  SIN_ESTRUCTURA: 'Instalación SQL pendiente',
  PENDIENTE_MIGRACION: 'Actualización pendiente',
  PENDIENTE_CONFIGURACION: 'Estructura instalada',
  CONFIGURADA: 'Configuración registrada',
  ERROR_ESTRUCTURA: 'Estructura incompatible',
  ERROR_VERIFICACION: 'Error de verificación',
}

export function getSchemaScreen(
  status: string,
): StatusCardContent {
  return Object.hasOwn(screens, status)
    ? screens[status]
    : screens.ERROR_ESTRUCTURA
}

export function getSchemaLabel(
  status: string,
): string {
  return Object.hasOwn(labels, status)
    ? labels[status]
    : 'Estado desconocido'
}