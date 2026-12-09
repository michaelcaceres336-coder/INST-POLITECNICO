import type { CSSProperties } from 'react'

export interface Appearance {
  primary: string
  logo: string | null
}

export const defaultAppearance: Appearance = {
  primary: '#16365D',
  logo: null,
}

const STORAGE_KEY = 'app-poli.appearance.dev.v1'

export function isValidLogo(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= 700000 &&
    /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value)
  )
}

export function loadAppearance(): Appearance {
  if (!import.meta.env.DEV) {
    return { ...defaultAppearance }
  }

  try {
    const stored = localStorage.getItem(STORAGE_KEY)

    if (stored) {
      const data = JSON.parse(stored)

      return {
        primary:
          typeof data.primary === 'string' &&
          /^#[0-9a-fA-F]{6}$/.test(data.primary)
            ? data.primary
            : defaultAppearance.primary,

        logo: isValidLogo(data.logo)
          ? data.logo
          : null,
      }
    }
  } catch {
    // Recuperar la apariencia original.
  }

  return { ...defaultAppearance }
}

export function saveAppearance(appearance: Appearance) {
  if (!import.meta.env.DEV) {
    throw new Error('Configuracion local deshabilitada')
  }

  localStorage.setItem(
    STORAGE_KEY,
    JSON.stringify(appearance),
  )
}

function rgb(color: string): number[] {
  return [1, 3, 5].map(position =>
    parseInt(color.slice(position, position + 2), 16),
  )
}

function luminance(color: string): number {
  const channels = rgb(color).map(value => {
    const channel = value / 255

    return channel <= 0.04045
      ? channel / 12.92
      : Math.pow((channel + 0.055) / 1.055, 2.4)
  })

  return (
    channels[0] * 0.2126 +
    channels[1] * 0.7152 +
    channels[2] * 0.0722
  )
}

function mix(
  color: string,
  target: number,
  amount: number,
): string {
  return '#' + rgb(color)
    .map(value =>
      Math.round(
        value * (1 - amount) + target * amount,
      )
        .toString(16)
        .padStart(2, '0'),
    )
    .join('')
}

export function appearanceStyle(
  appearance: Appearance,
): CSSProperties {
  const primary = appearance.primary

  const foreground =
    luminance(primary) <= 0.179
      ? '#FFFFFF'
      : '#000000'

  let ink = primary

  while (luminance(ink) > 0.1833) {
    ink = mix(ink, 0, 0.15)
  }

  return {
    '--primary': primary,

    '--primary-hover': mix(
      primary,
      foreground === '#FFFFFF' ? 0 : 255,
      0.13,
    ),

    '--brand-foreground': foreground,
    '--brand-ink': ink,
  } as CSSProperties
}