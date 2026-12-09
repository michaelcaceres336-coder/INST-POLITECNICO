import { useState } from 'react'
import type { ReactNode } from 'react'

import AppearanceMenu from './AppearanceMenu'

import {
  appearanceStyle,
  loadAppearance,
} from '../core/appearance/appearance'

import './appearance.css'

interface AppShellProps {
  children: ReactNode
}

export default function AppShell({
  children,
}: AppShellProps) {
  const [appearance, setAppearance] =
    useState(loadAppearance)

  return (
    <div
      className="app-shell"
      style={appearanceStyle(appearance)}
    >
      <header className="app-header">

        <div className="brand">

          <div className="brand-logo">
            {appearance.logo ? (
              <img
                src={appearance.logo}
                alt="Logotipo institucional"
              />
            ) : (
              <span aria-hidden="true">P</span>
            )}
          </div>

          <div>
            <div className="brand-name">
              APP_POLI
            </div>

            <div className="brand-description">
              Sistema de gestión institucional
            </div>
          </div>

        </div>

        <div className="header-actions">

          <span className="version">
            V2
          </span>

          {import.meta.env.DEV && (
            <AppearanceMenu
              appearance={appearance}
              setAppearance={setAppearance}
            />
          )}

        </div>

      </header>

      <main className="main-content">
        {children}
      </main>

      <footer className="app-footer">
        Instituto Politécnico · APP_POLI V2
      </footer>

    </div>
  )
}