import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { getSecurityOverview } from '../../lib/api/securityModule'
import type { Role } from '../../lib/api/auth'
import { renderRoute } from '../../test/renderRoute'
import { securityOverview, securitySource } from '../../test/security'
import { SecurityPage } from './SecurityPage'

vi.mock('../../lib/api/securityModule', () => ({ getSecurityOverview: vi.fn() }))
const session = vi.hoisted(() => ({ role: 'admin' as Role }))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: session.role } }) }))

const show = () => renderRoute('/security', '/security', <SecurityPage />)

describe('SecurityPage', () => {
  beforeEach(() => {
    session.role = 'admin'
    vi.mocked(getSecurityOverview).mockReset()
  })

  it('leads with the state, then the bars, the events, the sources and CrowdSec', async () => {
    vi.mocked(getSecurityOverview).mockResolvedValue(securityOverview())
    show()
    expect(
      await screen.findByRole('heading', { level: 1, name: '37 événements sur 24 h' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('img', {
        name: 'LAPI locale, 37 alertes sur 24 heures, au plus 14 en une heure',
      }),
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /crowdsecurity\/ssh-bf/ })).toHaveAttribute(
      'href',
      '/security/events?event=e1',
    )
    expect(screen.getByText('dont 4 depuis une heure')).toBeInTheDocument()
    // One tool only: nothing can be counted twice.
    expect(screen.queryByText(/Deux outils/)).not.toBeInTheDocument()
  })

  it('reads another period without dropping the one on screen', async () => {
    vi.mocked(getSecurityOverview).mockResolvedValueOnce(securityOverview())
    show()
    await screen.findByText('37 événements sur 24 h')
    vi.mocked(getSecurityOverview).mockReturnValue(new Promise(() => {}))
    await userEvent.click(screen.getByRole('button', { name: '7 j' }))
    expect(getSecurityOverview).toHaveBeenLastCalledWith('7d')
    expect(screen.getByText('37 événements sur 24 h')).toBeInTheDocument()
  })

  it('says which source fails and that its events are missing', async () => {
    vi.mocked(getSecurityOverview).mockResolvedValue(
      securityOverview({
        sources: [
          securitySource({
            status: 'error',
            lastError: 'connection',
            failingSince: new Date(Date.now() - 480_000).toISOString(),
          }),
        ],
      }),
    )
    show()
    const notice = await screen.findByText(/est en erreur depuis 8 min : connexion impossible/)
    expect(notice).toHaveTextContent('Ses événements manquent ci-dessous.')
    expect(screen.getByText('Injoignable depuis 8 min')).toBeInTheDocument()
    expect(screen.getAllByText(/^relevé à /)).toHaveLength(3)
  })

  it('explains itself without any source, and offers to add one to who can', async () => {
    const empty = securityOverview({
      sources: [],
      timelines: [],
      crowdsec: null,
      latestEvents: [],
    })
    vi.mocked(getSecurityOverview).mockResolvedValue(empty)
    const { unmount } = show()
    expect(
      await screen.findByRole('heading', { name: 'Aucune source de sécurité' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Ajouter une source' })).toBeInTheDocument()
    expect(screen.queryByText('0')).not.toBeInTheDocument()
    unmount()

    session.role = 'viewer'
    show()
    expect(await screen.findByText('Un administrateur peut ajouter une source.')).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Ajouter une source' })).not.toBeInTheDocument()
  })

  it('offers to try again when it cannot be read', async () => {
    vi.mocked(getSecurityOverview).mockRejectedValueOnce(new Error('Base illisible'))
    show()
    const error = await screen.findByRole('alert')
    expect(within(error).getByText('Base illisible')).toBeInTheDocument()
    vi.mocked(getSecurityOverview).mockResolvedValue(securityOverview())
    await userEvent.click(screen.getByRole('button', { name: /Réessayer/ }))
    expect(await screen.findByText('37 événements sur 24 h')).toBeInTheDocument()
  })
})
