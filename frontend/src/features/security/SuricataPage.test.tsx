import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { getSuricataOverview } from '../../lib/api/securityModule'
import { renderRoute } from '../../test/renderRoute'
import { suricataOverview, suricataSummary, syslogSource } from '../../test/security'
import { SuricataPage } from './SuricataPage'

vi.mock('../../lib/api/securityModule', () => ({ getSuricataOverview: vi.fn() }))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: 'viewer' } }) }))

const show = () => renderRoute('/security/suricata', '/security/suricata', <SuricataPage />)

describe('SuricataPage', () => {
  beforeEach(() => {
    vi.mocked(getSuricataOverview).mockReset().mockResolvedValue(suricataOverview())
  })

  it('leads with the serious alerts, then their severities, signatures and rankings', async () => {
    show()
    expect(
      await screen.findByRole('heading', { level: 1, name: '1 alerte critique et 5 élevées' }),
    ).toBeInTheDocument()
    expect(screen.getByText(/^375 alertes sur 24 h\./)).toBeInTheDocument()
    const severities = screen.getByRole('region', { name: 'Alertes par sévérité' })
    expect(within(severities).getByText('171')).toBeInTheDocument()
    const table = within(screen.getByRole('region', { name: 'Signatures fréquentes' }))
    expect(table.getByRole('link', { name: /^ET CINS/ })).toHaveAttribute(
      'href',
      expect.stringMatching(/^\/security\/events\?q=ET\+CINS.*&tool=suricata&period=24h$/),
    )
    for (const name of ['Catégories', 'Adresses fréquentes', 'Protocoles', 'Dernières détections'])
      expect(screen.getByRole('region', { name })).toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Lecture' })).toHaveTextContent(
      '375 messages lus, 0 illisible, 0 non conservé.',
    )
  })

  it('shows no number at all before the first message', async () => {
    vi.mocked(getSuricataOverview).mockResolvedValue(
      suricataOverview({
        sources: [syslogSource({ lastReceivedAt: null })],
        timelines: [],
        summary: {
          ...suricataSummary,
          alerts: null,
          signatures: [],
          categories: [],
          addresses: [],
          protocols: [],
          lastAlertAt: null,
        },
        latestEvents: [],
        intake: [],
      }),
    )
    show()
    expect(
      await screen.findByRole('heading', { level: 1, name: 'En attente du premier message' }),
    ).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Alertes par sévérité' })).not.toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Signatures fréquentes' })).not.toBeInTheDocument()
  })

  it('says which source fails and reads another period', async () => {
    vi.mocked(getSuricataOverview).mockResolvedValue(
      suricataOverview({
        sources: [
          syslogSource({
            status: 'error',
            lastError: 'port_in_use',
            failingSince: new Date(Date.now() - 840_000).toISOString(),
          }),
        ],
      }),
    )
    show()
    expect(await screen.findByText(/est en erreur depuis 14 min : port déjà/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: '7 j' }))
    expect(getSuricataOverview).toHaveBeenLastCalledWith('7d')
  })
})
