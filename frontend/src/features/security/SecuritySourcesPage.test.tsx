import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  deleteSecuritySource,
  getSecurityOverview,
  listSecuritySources,
  testSecuritySource,
  updateSecurityRetention,
  updateSecuritySource,
} from '../../lib/api/securityModule'
import type { Role } from '../../lib/api/auth'
import { renderRoute } from '../../test/renderRoute'
import {
  securityOverview,
  securitySource,
  sourceList,
  sourceTest,
  syslogSource,
} from '../../test/security'
import { SecuritySourcesPage } from './SecuritySourcesPage'

vi.mock('../../lib/api/securityModule', () => ({
  deleteSecuritySource: vi.fn(),
  getSecurityOverview: vi.fn(),
  listSecuritySources: vi.fn(),
  testSecuritySource: vi.fn(),
  updateSecurityRetention: vi.fn(),
  updateSecuritySource: vi.fn(),
}))
const session = vi.hoisted(() => ({ role: 'admin' as Role }))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: session.role } }) }))

const list = (...sources: ReturnType<typeof securitySource>[]) => sourceList(sources)
const show = () => renderRoute('/security/sources', '/security/sources', <SecuritySourcesPage />)

describe('SecuritySourcesPage', () => {
  beforeEach(() => {
    session.role = 'admin'
    vi.resetAllMocks()
    vi.mocked(listSecuritySources).mockResolvedValue(list(securitySource()))
    vi.mocked(getSecurityOverview).mockResolvedValue(securityOverview())
  })

  it('shows what each source gave, and the cause and the remedy of a failure', async () => {
    vi.mocked(listSecuritySources).mockResolvedValue(
      list(
        securitySource(),
        securitySource({
          id: 's2',
          name: 'Pare-feu',
          access: 'bouncer',
          status: 'error',
          lastError: 'http_status',
          lastErrorStatus: 502,
        }),
      ),
    )
    show()
    expect(await screen.findByText('37 alertes')).toBeInTheDocument()
    expect(screen.getByText('décisions seulement')).toBeInTheDocument()
    expect(screen.getByText('Réponse en erreur (502)')).toBeInTheDocument()
    expect(screen.getByText(/30 jours ou 50\s000 événements/)).toBeInTheDocument()
  })

  it('gives a viewer the state, not the address nor the actions', async () => {
    session.role = 'viewer'
    vi.mocked(listSecuritySources).mockResolvedValue(list(securitySource({ settings: null })))
    show()
    expect(await screen.findByText('LAPI locale')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Ajouter|Modifier/ })).not.toBeInTheDocument()
  })

  it('tests a stored source without asking for its secret', async () => {
    vi.mocked(testSecuritySource).mockResolvedValue(
      sourceTest({
        steps: [{ name: 'read', status: 'ok', error: null }],
        alerts: 5,
        decisions: 2,
      }),
    )
    show()
    await userEvent.click(await screen.findByRole('button', { name: /^Tester la source/ }))
    const result = await screen.findByRole('region', { name: 'Test de la source LAPI locale' })
    expect(within(result).getByText('5 alertes lues et 2 décisions actives.')).toBeInTheDocument()
    expect(testSecuritySource).toHaveBeenCalledWith('s1')
  })

  it('disables a source and keeps its settings and its secret', async () => {
    vi.mocked(updateSecuritySource).mockResolvedValue(securitySource({ enabled: false }))
    show()
    await userEvent.click(await screen.findByRole('button', { name: /^Désactiver/ }))
    const [id, input] = vi.mocked(updateSecuritySource).mock.calls[0]
    expect(id).toBe('s1')
    expect(input).toMatchObject({
      enabled: false,
      settings: { url: 'http://127.0.0.1:8080', machineId: 'monoops', intervalSeconds: 60 },
    })
    expect(input).not.toHaveProperty('secret')
  })

  it('shows a port that waits, and keeps its certificate when it is closed', async () => {
    const waiting = syslogSource({
      lastReceivedAt: null,
      certificateExpiresAt: new Date(Date.now() + 5 * 86_400_000).toISOString(),
    })
    vi.mocked(listSecuritySources).mockResolvedValue(list(waiting))
    vi.mocked(getSecurityOverview).mockResolvedValue(securityOverview({ timelines: [] }))
    vi.mocked(updateSecuritySource).mockResolvedValue(waiting)
    show()
    expect(await screen.findByText('port 6514, depuis 192.0.2.1')).toBeInTheDocument()
    expect(screen.getByText('rien reçu encore')).toBeInTheDocument()
    expect(screen.getByText(/^Le certificat expire le/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Désactiver/ }))
    const [, input] = vi.mocked(updateSecuritySource).mock.calls[0]
    expect(input.settings.certificate).toBe(waiting.settings?.certificate)
    expect(input).not.toHaveProperty('secret')
    expect(input).not.toHaveProperty('certificateName')
  })

  it('asks before it deletes', async () => {
    vi.mocked(deleteSecuritySource).mockResolvedValue()
    show()
    await userEvent.click(await screen.findByRole('button', { name: /^Supprimer la source LAPI/ }))
    expect(deleteSecuritySource).not.toHaveBeenCalled()
    const question = screen.getByRole('region', { name: 'Suppression d’une source' })
    expect(question).toHaveTextContent('Rien ne change dans CrowdSec.')
    await userEvent.click(within(question).getByRole('button', { name: 'Supprimer la source' }))
    await waitFor(() => expect(question).not.toBeInTheDocument())
    expect(vi.mocked(deleteSecuritySource).mock.calls[0][0]).toBe('s1')
  })

  it('changes how long the events are kept', async () => {
    vi.mocked(updateSecurityRetention).mockResolvedValue({ retentionDays: 90 })
    show()
    const field = await screen.findByLabelText('Conserver (jours)')
    await userEvent.clear(field)
    await userEvent.type(field, '400')
    await userEvent.click(screen.getByRole('button', { name: 'Enregistrer' }))
    expect(await screen.findByText('Au plus 365 jours')).toBeInTheDocument()
    await userEvent.clear(field)
    await userEvent.type(field, '90')
    await userEvent.click(screen.getByRole('button', { name: 'Enregistrer' }))
    expect(await screen.findByText('Durée enregistrée.')).toBeInTheDocument()
    expect(updateSecurityRetention).toHaveBeenCalledExactlyOnceWith(90)
  })
})
