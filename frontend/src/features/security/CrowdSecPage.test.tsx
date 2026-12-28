import { screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  getCrowdSecOverview,
  listSecurityDecisions,
  listSecurityEvents,
  type CrowdSecOverview,
} from '../../lib/api/securityModule'
import { renderRoute } from '../../test/renderRoute'
import {
  crowdSecSummary,
  securityDecision,
  securityEvent,
  securityOverview,
  securitySource,
} from '../../test/security'
import { CrowdSecPage } from './CrowdSecPage'

vi.mock('../../lib/api/securityModule', () => ({
  getCrowdSecOverview: vi.fn(),
  listSecurityDecisions: vi.fn(),
  listSecurityEvents: vi.fn(),
}))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: 'viewer' } }) }))

const { window, sources, timelines } = securityOverview()
const overview: CrowdSecOverview = { window, sources, timelines, summary: crowdSecSummary }
const show = () => renderRoute('/security/crowdsec', '/security/crowdsec', <CrowdSecPage />)

describe('CrowdSecPage', () => {
  beforeEach(() => {
    vi.mocked(getCrowdSecOverview).mockReset().mockResolvedValue(overview)
    vi.mocked(listSecurityDecisions)
      .mockReset()
      .mockResolvedValue({
        decisions: [
          securityDecision(),
          securityDecision({ id: 'd2', origin: 'cscli', scope: 'Range', value: '198.51.100.0/24' }),
        ],
        nextCursor: null,
      })
    vi.mocked(listSecurityEvents)
      .mockReset()
      .mockResolvedValue({ events: [securityEvent()], nextCursor: null })
  })

  it('shows the active decisions and never offers to change one', async () => {
    show()
    expect(
      await screen.findByRole('heading', { name: '9 décisions actives sur 6 adresses' }),
    ).toBeInTheDocument()
    const rows = await screen.findAllByRole('row')
    expect(within(rows[1]).getByText('Bannissement')).toBeInTheDocument()
    expect(within(rows[1]).getByText('2 h 05')).toBeInTheDocument()
    expect(within(rows[2]).getByText('Ajout manuel')).toBeInTheDocument()
    expect(within(rows[2]).getByText(/Range/)).toBeInTheDocument()
    expect(screen.getByText('11 expirées, 3 levées sur 24 h')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /lever|bannir|supprimer/i })).toBeNull()
  })

  it('says that a bouncer key gives no alert instead of counting zero', async () => {
    vi.mocked(getCrowdSecOverview).mockResolvedValue({
      ...overview,
      sources: [securitySource({ access: 'bouncer' })],
      timelines: [],
      summary: { ...crowdSecSummary, alerts: null, scenarios: [] },
    })
    show()
    expect(await screen.findAllByText('non accessibles')).toHaveLength(2)
    expect(
      screen.getByText('Les scénarios viennent des alertes, qui ne sont pas lues.'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
  })

  it('warns when more decisions exist than were read', async () => {
    vi.mocked(getCrowdSecOverview).mockResolvedValue({
      ...overview,
      summary: {
        ...crowdSecSummary,
        decisions: { ...crowdSecSummary.decisions!, truncated: true },
      },
    })
    show()
    expect(await screen.findByText(/la liste et les nombres sont un minimum/)).toBeInTheDocument()
  })
})
