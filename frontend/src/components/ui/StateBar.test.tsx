import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { StateBar } from './StateBar'

describe('StateBar', () => {
  it('writes the count of every state, not only its colour', () => {
    render(
      <StateBar
        segments={[
          { key: 'running', label: 'en ligne', count: 4, tone: 'success' },
          { key: 'exited', label: 'arrêté', count: 1, tone: 'neutral' },
        ]}
      />,
    )
    const items = screen.getAllByRole('listitem').map((item) => item.textContent)
    expect(items).toEqual(['4 en ligne', '1 arrêté'])
  })

  it('draws no colour for a state nobody is in', () => {
    const { container } = render(
      <StateBar
        segments={[
          { key: 'active', label: 'actives', count: 12, tone: 'success' },
          { key: 'failed', label: 'en échec', count: 0, tone: 'danger' },
        ]}
      />,
    )
    expect(screen.getAllByRole('listitem')[1]).toHaveTextContent('0 en échec')
    expect(container.querySelectorAll('[style*="flex-grow"]')).toHaveLength(1)
  })
})
