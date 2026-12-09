import { useState } from 'react'

import type {
  ChangeEvent,
  Dispatch,
  SetStateAction,
} from 'react'

import {
  defaultAppearance,
  isValidLogo,
  saveAppearance,
} from '../core/appearance/appearance'

import type {
  Appearance,
} from '../core/appearance/appearance'

interface AppearanceMenuProps {
  appearance: Appearance
  setAppearance: Dispatch<SetStateAction<Appearance>>
}

function readImage(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()

    reader.onload = () => {
      if (typeof reader.result === 'string') {
        resolve(reader.result)
      } else {
        reject(new Error('Imagen no valida'))
      }
    }

    reader.onerror = () => {
      reject(new Error('No se pudo leer la imagen'))
    }

    reader.readAsDataURL(file)
  })
}

export default function AppearanceMenu({
  appearance,
  setAppearance,
}: AppearanceMenuProps) {
  const [message, setMessage] = useState('')
  const [reading, setReading] = useState(false)

  function changeColor(
    event: ChangeEvent<HTMLInputElement>,
  ) {
    const primary = event.target.value

    setAppearance(previous => ({
      ...previous,
      primary,
    }))

    setMessage('Cambios sin guardar.')
  }

  async function changeLogo(
    event: ChangeEvent<HTMLInputElement>,
  ) {
    const file = event.currentTarget.files?.[0]

    event.currentTarget.value = ''

    if (!file) {
      return
    }

    const allowedTypes = [
      'image/png',
      'image/jpeg',
      'image/webp',
    ]

    if (!allowedTypes.includes(file.type)) {
      setMessage('Selecciona una imagen PNG, JPG o WebP.')
      return
    }

    if (file.size > 512 * 1024) {
      setMessage('La imagen debe pesar menos de 512 KB.')
      return
    }

    setReading(true)

    try {
      const logo = await readImage(file)

      if (!isValidLogo(logo)) {
        throw new Error('Imagen no valida')
      }

      const image = new Image()

      image.src = logo

      await image.decode()

      if (
        image.naturalWidth > 2048 ||
        image.naturalHeight > 2048
      ) {
        setMessage(
          'La imagen no debe superar 2048 × 2048 píxeles.',
        )
        return
      }

      setAppearance(previous => ({
        ...previous,
        logo,
      }))

      setMessage('Logotipo actualizado. Guarda los cambios.')
    } catch {
      setMessage('No pudimos cargar la imagen seleccionada.')
    } finally {
      setReading(false)
    }
  }

  function save() {
    try {
      saveAppearance(appearance)
      setMessage('Apariencia guardada en este navegador.')
    } catch {
      setMessage('No pudimos guardar los cambios.')
    }
  }

  function reset() {
    setAppearance({ ...defaultAppearance })

    try {
      saveAppearance(defaultAppearance)
      setMessage('Apariencia original restaurada.')
    } catch {
      setMessage(
        'Vista restaurada, pero no se pudo guardar.',
      )
    }
  }

  function removeLogo() {
    setAppearance(previous => ({
      ...previous,
      logo: null,
    }))

    setMessage('Logotipo retirado. Guarda los cambios.')
  }

  return (
    <details className="appearance-menu">
      <summary>Apariencia</summary>

      <div className="appearance-panel">

        <h2>Apariencia institucional</h2>

        <p className="appearance-description">
          Personaliza los colores y el logotipo de APP_POLI.
        </p>

        <label htmlFor="institutional-color">
          Color principal
        </label>

        <div className="appearance-color-row">
          <input
            id="institutional-color"
            type="color"
            value={appearance.primary}
            onChange={changeColor}
          />

          <span>
            {appearance.primary.toUpperCase()}
          </span>
        </div>

        <label htmlFor="institutional-logo">
          Logotipo institucional
        </label>

        <div className="appearance-logo-preview">
          {appearance.logo ? (
            <img
              src={appearance.logo}
              alt="Logotipo institucional"
            />
          ) : (
            <span>P</span>
          )}
        </div>

        <input
          id="institutional-logo"
          type="file"
          accept="image/png,image/jpeg,image/webp"
          disabled={reading}
          onChange={changeLogo}
        />

        <p className="appearance-description">
          PNG, JPG o WebP. Máximo 512 KB.
          Recomendamos una imagen cuadrada.
        </p>

        {appearance.logo && (
          <button
            type="button"
            className="appearance-secondary"
            onClick={removeLogo}
            disabled={reading}
          >
            Quitar logotipo
          </button>
        )}

        <button
          type="button"
          className="primary-button"
          onClick={save}
          disabled={reading}
        >
          Guardar cambios
        </button>

        <button
          type="button"
          className="appearance-secondary"
          onClick={reset}
          disabled={reading}
        >
          Restaurar apariencia original
        </button>

        <p
          className="appearance-message"
          role="status"
        >
          {message}
        </p>

        <p className="appearance-description">
          Modo desarrollo: los cambios se guardan
          únicamente en este navegador.
        </p>

      </div>
    </details>
  )
}