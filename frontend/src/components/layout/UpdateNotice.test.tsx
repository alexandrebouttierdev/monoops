import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { UpdateNotice as Notice } from '../../lib/updates'
import { UpdateNotice } from './UpdateNotice'

const model = vi.hoisted(() => ({ notice: null as Notice | null, reload: vi.fn() }))
vi.mock('../../hooks/useUpdateNotice', () => ({ useUpdateNotice: () => model }))

function renderNotice(notice: Notice | null, onNavigate = vi.fn()) {
  model.notice = notice
  return render(
    <MemoryRouter>
      <UpdateNotice collapsed={false} onNavigate={onNavigate} />
    </MemoryRouter>,
  )
}

describe('UpdateNotice', () => {
  it('shows nothing when MonoOps is up to date', () => {
    expect(renderNotice(null).container).toBeEmptyDOMElement()
  })

  it('leads to the settings and closes the menu', async () => {
    const onNavigate = vi.fn()
    renderNotice({ kind: 'available', label: 'Mise à jour 3.3.0 disponible' }, onNavigate)
    const link = screen.getByRole('link', { name: 'Mise à jour 3.3.0 disponible' })
    expect(link).toHaveAttribute('href', '/settings')
    await userEvent.click(link)
    expect(onNavigate).toHaveBeenCalledOnce()
  })

  it('reloads an interface older than the Manager', async () => {
    renderNotice({ kind: 'reload', label: 'Recharger pour la version 3.3.0' })
    await userEvent.click(screen.getByRole('button', { name: 'Recharger pour la version 3.3.0' }))
    expect(model.reload).toHaveBeenCalledOnce()
  })
})
