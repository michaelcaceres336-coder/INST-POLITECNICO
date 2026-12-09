import { useId } from 'react'
import type { ReactNode } from 'react'

export interface StatusCardContent {
  title: string
  description: string
  detail: string
  tone: 'success' | 'warning' | 'error' | 'neutral'
  icon: string
}

interface StatusCardProps {
  content: StatusCardContent
  loading: boolean
  onRetry: () => void
  technicalDetails?: ReactNode
}

export default function StatusCard({
  content,
  loading,
  onRetry,
  technicalDetails,
}: StatusCardProps) {
  const titleId = useId()

  return (
    <section
      className="welcome-card"
      aria-labelledby={titleId}
      aria-busy={loading}
    >
      <div
        className="status-content"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        <div
          className={`status-icon ${content.tone}`}
          aria-hidden="true"
        >
          {content.icon}
        </div>

        <h1 id={titleId}>
          {content.title}
        </h1>

        <p className="description">
          {content.description}
        </p>

        <div className="separator" />

        <p className="detail">
          {content.detail}
        </p>
      </div>

      <button
        type="button"
        className="primary-button"
        onClick={onRetry}
        disabled={loading}
      >
        {loading
          ? 'Comprobando...'
          : 'Consultar estado'}
      </button>

      {technicalDetails && (
        <details className="technical-details">
          <summary>
            Información técnica
          </summary>

          <div className="technical-content">
            {technicalDetails}
          </div>
        </details>
      )}
    </section>
  )
}