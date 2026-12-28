import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  getSecurityEvent,
  listSecurityEvents,
  listSecuritySources,
} from '../../lib/api/securityModule'
import { renderRoute } from '../../test/renderRoute'
import {
  securityEvent,
  securitySource,
  sourceList,
  suricataEvent,
  syslogSource,
} from '../../test/security'
import { SecurityEventsPage } from './SecurityEventsPage'

vi.mock('../../lib/api/securityModule', () => ({
  getSecurityEvent: vi.fn(),
  listSecurityEvents: vi.fn(),
  listSecuritySources: vi.fn(),
}))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: 'admin' } }) }))

const sources = sourceList([securitySource()])
const other = securityEvent({ id: 'e2', title: 'crowdsecurity/http-probing', eventCount: 1 })
const show = (at = '/security/events') =>
  renderRoute('/security/events', at, <SecurityEventsPage />)
const address = () => screen.getByLabelText('Adresse de la page').textContent
const list = () => screen.findByRole('region', { name: 'Liste des événements' })

describe('SecurityEventsPage', () => {
  beforeEach(() => {
    vi.mocked(listSecuritySources).mockReset().mockResolvedValue(sources)
    vi.mocked(listSecurityEvents)
      .mockReset()
      .mockResolvedValue({ events: [securityEvent()], nextCursor: null })
    vi.mocked(getSecurityEvent)
      .mockReset()
      .mockResolvedValue({ ...securityEvent(), raw: { scenario: 'crowdsecurity/ssh-bf' } })
  })

  it('loads the next page after the first', async () => {
    vi.mocked(listSecurityEvents)
      .mockResolvedValueOnce({ events: [securityEvent()], nextCursor: 'next' })
      .mockResolvedValueOnce({ events: [other], nextCursor: null })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Charger la suite' }))
    expect(await screen.findByText('2 événements affichés')).toBeInTheDocument()
    expect(vi.mocked(listSecurityEvents).mock.calls[1][0].cursor).toBe('next')
    expect(screen.queryByRole('button', { name: 'Charger la suite' })).not.toBeInTheDocument()
  })

  it('keeps its filters in the address and asks the server once per search', async () => {
    show()
    await list()
    await userEvent.type(screen.getByRole('searchbox'), 'ssh')
    await userEvent.selectOptions(screen.getByLabelText('Sévérité'), 'severe')
    await waitFor(() =>
      expect(vi.mocked(listSecurityEvents).mock.lastCall?.[0]).toMatchObject({
        search: 'ssh',
        severities: ['critical', 'high'],
      }),
    )
    expect(address()).toBe('/security/events?q=ssh&severity=severe')
    const searches = vi.mocked(listSecurityEvents).mock.calls.map(([query]) => query.search)
    expect(searches).not.toContain('s')
  })

  it('tells an empty period from filters that match nothing', async () => {
    vi.mocked(listSecurityEvents).mockResolvedValue({ events: [], nextCursor: null })
    show('/security/events?q=nothing')
    expect(await screen.findByText('Aucun événement ne correspond')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Retirer les filtres' }))
    expect(await screen.findByText('Aucun événement sur la période')).toBeInTheDocument()
  })

  it('opens the detail of an event, then every event of its address', async () => {
    show()
    await userEvent.click(within(await list()).getByRole('button', { name: /ssh-bf/ }))
    const detail = await screen.findByRole('region', { name: 'Détail de l’événement' })
    expect(await within(detail).findByText('Bannissement')).toBeInTheDocument()
    expect(within(detail).getByText(/MonoOps ne peut ni la lever/)).toBeInTheDocument()
    expect(within(detail).getByText(/"scenario": "crowdsecurity\/ssh-bf"/)).toBeInTheDocument()
    expect(address()).toBe('/security/events?event=e1')

    await userEvent.click(
      within(detail).getByRole('button', { name: 'Événements de cette adresse' }),
    )
    expect(address()).toBe('/security/events?q=203.0.113.45')
  })

  it('offers the tools and the records only when there is a choice', async () => {
    const { unmount } = show()
    await list()
    expect(vi.mocked(listSecurityEvents).mock.lastCall?.[0]).toMatchObject({ kinds: ['alert'] })
    expect(screen.queryByRole('group', { name: 'Outil' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Type')).not.toBeInTheDocument()
    unmount()

    vi.mocked(listSecuritySources).mockResolvedValue(
      sourceList([securitySource(), syslogSource({ eventTypes: ['dns', 'stats'] })]),
    )
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Suricata' }))
    await waitFor(() =>
      expect(vi.mocked(listSecurityEvents).mock.lastCall?.[0].sourceType).toBe('suricata'),
    )
    const types = screen.getByLabelText('Type')
    expect(
      within(types)
        .getAllByRole('option')
        .map((option) => option.textContent),
    ).toEqual(['Alertes', 'Requêtes DNS'])
    await userEvent.selectOptions(types, 'dns')
    await waitFor(() =>
      expect(vi.mocked(listSecurityEvents).mock.lastCall?.[0].kinds).toEqual(['dns']),
    )
    expect(address()).toBe('/security/events?tool=suricata&kind=dns')
  })

  it('details an alert of Suricata without speaking of a decision', async () => {
    vi.mocked(getSecurityEvent).mockResolvedValue({ ...suricataEvent(), raw: { flow_id: 1 } })
    show('/security/events?event=n1')
    const detail = await screen.findByRole('region', { name: 'Détail de l’événement' })
    expect(await within(detail).findByText('192.0.2.10:443')).toBeInTheDocument()
    expect(within(detail).getByText(/sans le bloquer/)).toBeInTheDocument()
    expect(within(detail).getByText(/Sans le contenu des paquets/)).toBeInTheDocument()
    expect(within(detail).queryByText('Décision')).not.toBeInTheDocument()
  })

  it('says why the original JSON is missing for a viewer', async () => {
    vi.mocked(getSecurityEvent).mockResolvedValue({ ...securityEvent({ action: null }), raw: null })
    show('/security/events?event=e1')
    expect(await screen.findByText(/réservé aux opérateurs/)).toBeInTheDocument()
    expect(screen.getByText(/sans prendre de décision/)).toBeInTheDocument()
  })

  it('asks for a source instead of showing an empty list', async () => {
    vi.mocked(listSecuritySources).mockResolvedValue({ ...sources, sources: [] })
    show()
    expect(await screen.findByText('Aucune source de sécurité')).toBeInTheDocument()
  })
})
