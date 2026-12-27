import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { defaultPercentThresholds, noThresholds } from '../../lib/gauge'
import { MetricGauge } from './MetricGauge'

const base = {
  label: 'Mémoire',
  value: 30.6,
  display: '30,6',
  unit: '%',
  tone: 'ram' as const,
  level: 'normal' as const,
  thresholds: defaultPercentThresholds,
}

describe('MetricGauge', () => {
  it('says the measure and its level in words', () => {
    render(<MetricGauge {...base} caption="4,6 Go utilisés" />)
    expect(
      screen.getByRole('img', { name: 'Mémoire : 30,6 %, 4,6 Go utilisés, normal' }),
    ).toBeInTheDocument()
    expect(screen.getByText('Normal')).toBeInTheDocument()
  })

  it('writes the level when a threshold is crossed', () => {
    render(<MetricGauge {...base} value={94} display="94" level="critical" />)
    expect(screen.getByText('Critique')).toBeInTheDocument()
  })

  it('shows a dash, never zero, without a measure', () => {
    render(<MetricGauge {...base} value={null} display="0" state="none" level={null} />)
    expect(screen.getByRole('img', { name: 'Mémoire : mesure indisponible' })).toBeInTheDocument()
    expect(screen.getByText('—')).toBeInTheDocument()
    expect(screen.queryByText('0')).not.toBeInTheDocument()
  })

  it('marks an old value as such, whatever its level', () => {
    render(<MetricGauge {...base} state="stale" level="critical" />)
    expect(screen.getByText('Périmé')).toBeInTheDocument()
    expect(screen.queryByText('Critique')).not.toBeInTheDocument()
  })

  it('does not call a value normal without a threshold', () => {
    render(<MetricGauge {...base} level={null} thresholds={noThresholds} />)
    expect(screen.getByText('Sans seuil')).toBeInTheDocument()
  })
})
