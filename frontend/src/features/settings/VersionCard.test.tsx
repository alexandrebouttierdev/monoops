import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { updateQueryKey } from '../../hooks/useUpdateStatus'
import type { UpdateRun, UpdateStatus } from '../../lib/api/updates'
import { checkForUpdate, getUpdateStatus, requestUpdate } from '../../lib/api/updates'
import { VersionCard } from './VersionCard'

vi.mock('../../lib/api/updates', () => ({
  getUpdateStatus: vi.fn(),
  checkForUpdate: vi.fn(),
  requestUpdate: vi.fn(),
}))

const session = vi.hoisted(() => ({ role: 'admin' }))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: session.role } }) }))
vi.mock('../../lib/refresh', () => ({ useRefreshInterval: () => 0 }))

const status: UpdateStatus = {
  currentVersion: '3.2.4',
  checkEnabled: true,
  checkedAt: '2026-12-27T09:00:00Z',
  checkFailure: null,
  latest: {
    version: '3.3.0',
    publishedAt: '2026-12-20T10:00:00Z',
    notes: '### Nouveautés\n<img src=x onerror=alert(1)>',
    url: 'https://github.com/alexandrebouttierdev/monoops/releases/tag/v3.3.0',
    newer: true,
    major: false,
    installable: true,
  },
  canInstall: true,
  unavailable: null,
  run: null,
}

const running: UpdateRun = {
  id: 'a',
  from: '3.2.4',
  to: '3.3.0',
  state: 'running',
  stage: 'download',
  failure: null,
  rollback: null,
  message: null,
  startedAt: '2026-12-27T10:00:00Z',
  finishedAt: null,
}

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <VersionCard />
    </QueryClientProvider>,
  )
  return client
}

describe('VersionCard', () => {
  beforeEach(() => {
    session.role = 'admin'
    vi.mocked(getUpdateStatus).mockReset().mockResolvedValue(status)
    vi.mocked(checkForUpdate).mockReset()
    vi.mocked(requestUpdate).mockReset().mockResolvedValue({ requested: true, version: '3.3.0' })
  })

  it('shows the notes as text and installs after a confirmation', async () => {
    const user = userEvent.setup()
    renderCard()
    const notes = await screen.findByRole('region', { name: 'Notes de la version 3.3.0' })
    expect(notes).toHaveTextContent('<img src=x onerror=alert(1)>')
    expect(notes.querySelector('img')).toBeNull()

    await user.click(screen.getByRole('button', { name: 'Mettre à jour vers 3.3.0' }))
    expect(requestUpdate).not.toHaveBeenCalled()
    expect(screen.queryByLabelText(/pour confirmer/)).not.toBeInTheDocument()
    vi.mocked(getUpdateStatus).mockResolvedValue({ ...status, run: running })
    await user.click(screen.getByRole('button', { name: 'Installer la version 3.3.0' }))
    expect(requestUpdate).toHaveBeenCalledWith('3.3.0', '')

    expect(await screen.findByText('Téléchargement')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Mettre à jour|Vérifier/ })).not.toBeInTheDocument()
  })

  it('gives the Docker command in a container', async () => {
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...status,
      canInstall: false,
      unavailable: 'container',
    })
    renderCard()
    expect(
      await screen.findByText('docker compose pull && docker compose up -d'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Mettre à jour/ })).not.toBeInTheDocument()
  })

  it('asks for the number of a major version', async () => {
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...status,
      latest: { ...status.latest!, version: '4.0.0', major: true },
    })
    const user = userEvent.setup()
    renderCard()
    await user.click(await screen.findByRole('button', { name: 'Mettre à jour vers 4.0.0' }))
    await user.type(screen.getByLabelText('Saisissez « 4.0.0 » pour confirmer'), '4')
    await user.click(screen.getByRole('button', { name: 'Installer la version 4.0.0' }))
    expect(await screen.findByText('Saisissez exactement le numéro de version')).toBeInTheDocument()
    expect(requestUpdate).not.toHaveBeenCalled()
    await user.type(screen.getByLabelText('Saisissez « 4.0.0 » pour confirmer'), '.0.0')
    await user.click(screen.getByRole('button', { name: 'Installer la version 4.0.0' }))
    await waitFor(() => expect(requestUpdate).toHaveBeenCalledWith('4.0.0', '4.0.0'))
  })

  it('keeps the confirmation open when the Manager refuses', async () => {
    vi.mocked(requestUpdate).mockRejectedValue(new Error('Une sauvegarde est en cours.'))
    const user = userEvent.setup()
    renderCard()
    await user.click(await screen.findByRole('button', { name: 'Mettre à jour vers 3.3.0' }))
    await user.click(screen.getByRole('button', { name: 'Installer la version 3.3.0' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Une sauvegarde est en cours.')
    expect(screen.getByRole('button', { name: 'Installer la version 3.3.0' })).toBeEnabled()
  })

  it('stays on the progress while the Manager does not answer', async () => {
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...status,
      run: { ...running, stage: 'restart' },
    })
    const client = renderCard()
    expect(await screen.findByText(/Vous pouvez quitter cette page/)).toBeInTheDocument()
    vi.mocked(getUpdateStatus).mockRejectedValue(new Error('Impossible de joindre le Manager.'))
    await client.invalidateQueries({ queryKey: updateQueryKey })
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('MonoOps redémarre'))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('reloads the interface once the update it followed is done', async () => {
    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    const done: UpdateStatus = {
      ...status,
      currentVersion: '3.3.0',
      latest: null,
      run: { ...running, state: 'succeeded', stage: 'restart', finishedAt: '2026-12-27T10:01:00Z' },
    }
    vi.mocked(getUpdateStatus).mockResolvedValue({ ...status, run: running })
    const client = renderCard()
    await screen.findByText('Téléchargement')
    vi.mocked(getUpdateStatus).mockResolvedValue(done)
    await client.invalidateQueries({ queryKey: updateQueryKey })
    await waitFor(() => expect(reload).toHaveBeenCalledOnce())
    vi.unstubAllGlobals()
  })

  it('does not reload for an update that was already done', async () => {
    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...status,
      currentVersion: '3.3.0',
      latest: null,
      run: { ...running, state: 'succeeded' },
    })
    renderCard()
    expect(await screen.findByText('MonoOps 3.3.0 est installé')).toBeInTheDocument()
    expect(reload).not.toHaveBeenCalled()
    vi.unstubAllGlobals()
  })

  it('gives the command to an installation without the update service', async () => {
    vi.mocked(getUpdateStatus).mockResolvedValue({
      ...status,
      canInstall: false,
      unavailable: 'not_installed',
    })
    renderCard()
    expect(await screen.findByText(/install\.sh \| sudo bash/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Mettre à jour/ })).not.toBeInTheDocument()
  })

  it('checks on demand', async () => {
    vi.mocked(getUpdateStatus).mockResolvedValue({ ...status, latest: null, checkedAt: null })
    vi.mocked(checkForUpdate).mockResolvedValue({ ...status, checkFailure: 'unreachable' })
    const user = userEvent.setup()
    renderCard()
    expect(await screen.findByText('Pas encore vérifiée')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Vérifier maintenant' }))
    expect(await screen.findByText('Version 3.3.0 disponible')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent("GitHub n'a pas répondu")
  })

  it('only informs the other accounts', async () => {
    session.role = 'operator'
    vi.mocked(getUpdateStatus).mockResolvedValue({ ...status, unavailable: 'not_installed' })
    renderCard()
    expect(await screen.findByText('Version 3.3.0 disponible')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByText(/sudo bash/)).not.toBeInTheDocument()
  })
})
