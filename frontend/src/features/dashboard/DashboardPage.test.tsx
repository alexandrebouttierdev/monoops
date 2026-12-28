import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { TopBar } from '../../components/layout/TopBar'
import type { Alert } from '../../lib/api/alerts'
import type { ContainerInfo } from '../../lib/api/monitoring'
import { RefreshProvider } from '../../lib/refresh'
import { ThemeProvider } from '../../lib/theme'
import {
  securityOverview,
  securitySource,
  sourceList,
  suricataEvent,
  suricataSummary,
  syslogSource,
} from '../../test/security'
import { DashboardPage } from './DashboardPage'

vi.mock('../../hooks/useSession', () => ({
  useSession: () => ({ user: { username: 'admin', role: 'admin' }, roleLabel: 'Administrateur' }),
  useSignOut: () => ({ signOut: vi.fn(), isPending: false, error: null }),
}))

const now = Date.now()
const recordedAt = new Date(now - 4_000).toISOString()
const earlier = new Date(now - 30 * 60_000).toISOString()

type Labels = Record<string, string> | null

function sample(name: string, value: number, unit = 'bytes', labels: Labels = null) {
  return { name, value, unit, labels, recordedAt }
}

function filesystem(mountpoint: string, device: string, used: number, total: number) {
  const labels = { mountpoint, device }
  return [
    sample('filesystem.used', used, 'bytes', labels),
    sample('filesystem.total', total, 'bytes', labels),
    sample('filesystem.percent', (used / total) * 100, 'percent', labels),
  ]
}

const samples = [
  sample('cpu.percent', 21.4, 'percent', { core: 'all' }),
  sample('cpu.cores', 4, 'count'),
  sample('cpu.load1', 0.42, 'processes'),
  sample('cpu.load5', 0.3, 'processes'),
  sample('cpu.load15', 0.2, 'processes'),
  sample('memory.used', 1024 ** 3),
  sample('memory.total', 2 * 1024 ** 3),
  sample('memory.available', 1024 ** 3),
  ...filesystem('/', '/dev/sda1', 400e6, 1000e6),
  // A Snap image is always full: it must not weigh on the volumes.
  ...filesystem('/snap/core/1', '/dev/loop1', 100e6, 100e6),
  sample('network.rx_bytes', 5000, 'bytes', { interface: 'eth0' }),
  sample('network.tx_bytes', 3000, 'bytes', { interface: 'eth0' }),
  sample('network.rx_bytes_per_second', 1000, 'bytes_per_second', { interface: 'eth0' }),
  sample('network.tx_bytes_per_second', 500, 'bytes_per_second', { interface: 'eth0' }),
]

const collector = { status: 'ok', lastSuccessAt: recordedAt }
const host = {
  hostname: 'nas',
  os: { distribution: 'Debian', version: '13' },
  kernelVersion: '6.12',
  bootTime: new Date(now - 3_600_000).toISOString(),
  uptimeSeconds: 3600,
  collector,
}

function dashboard(docker: { status: string; lastSuccessAt: string | null } = collector) {
  return {
    host,
    containers: { total: 0, running: 0, stopped: 0, other: 0 },
    metrics: [],
    collectors: { system: collector, docker },
  }
}

function container(name: string, state: string, status: string): ContainerInfo {
  return {
    id: name,
    dockerId: name,
    name,
    image: `${name}:1`,
    state,
    status,
    createdAt: null,
    startedAt: null,
    uptimeSeconds: state === 'running' ? 7200 : null,
    restartCount: 0,
    restartPolicy: '',
    ports: [],
    networks: [],
    mounts: [],
    lastObservedAt: recordedAt,
    removedAt: null,
  }
}

const alert: Alert = {
  id: 'alert',
  ruleId: 'rule',
  ruleName: 'Disque presque plein',
  ruleType: 'host_metric',
  severity: 'critical',
  state: 'firing',
  targetKey: 'host',
  target: {
    kind: 'host',
    metric: 'filesystem.percent',
    labels: { mountpoint: '/' },
    containerId: null,
    containerName: null,
    unit: null,
    collector: null,
    sourceId: null,
    sourceName: null,
  },
  value: 96,
  threshold: 95,
  observed: null,
  firedAt: earlier,
  acknowledgedAt: null,
  acknowledgedBy: null,
  resolvedAt: null,
  resolution: null,
  silenced: false,
  lastNotifiedAt: null,
}

const noFinding = { critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 }

type Answer = { status?: number; body: unknown } | 'network-error'

/** Answers by path; the longest matching prefix wins. */
let answers: Record<string, Answer>

function failure(status: number, code: string): Answer {
  return { status, body: { error: { code, message: 'x' } } }
}

function respond(url: string): Promise<Response> {
  const path = Object.keys(answers)
    .filter((prefix) => url.startsWith(`/api/v1${prefix}`))
    .sort((left, right) => right.length - left.length)[0]
  const answer = path === undefined ? undefined : answers[path]
  if (answer === undefined) throw new Error(`Unexpected request: ${url}`)
  if (answer === 'network-error') return Promise.reject(new TypeError('Failed to fetch'))
  return Promise.resolve(
    new Response(JSON.stringify(answer.body), { status: answer.status ?? 200 }),
  )
}

beforeEach(() => {
  answers = {
    '/dashboard': { body: dashboard() },
    '/host': { body: host },
    '/host/metrics/current': { body: { status: 'ok', lastSuccessAt: recordedAt, samples } },
    '/host/metrics/': { body: { samples: [], nextCursor: null } },
    '/containers': { body: { containers: [], nextCursor: null } },
    '/events': { body: { events: [], nextCursor: null } },
    '/alerts': { body: { alerts: [], nextCursor: null } },
    '/alert-rules': { body: { rules: [], catalog: {} } },
    '/settings': { body: { metricsRetentionDays: 7 } },
    '/security/sources': {
      body: sourceList([]),
    },
    '/system/units': {
      body: {
        status: 'ok',
        collectedAt: recordedAt,
        counts: { total: 10, active: 8, failed: 0, activeTimers: 2 },
        units: [],
        manageableUnits: [],
      },
    },
    '/vulnerabilities/summary': {
      body: {
        totals: noFinding,
        total: 0,
        fixable: 0,
        latestScan: null,
        lastSuccessfulScan: null,
        running: false,
        nextScanAt: null,
        intervalHours: 24,
        defaultIntervalHours: 24,
        intervalSource: 'config',
        recent: [],
      },
    },
  }
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL) => respond(String(input))),
  )
})

afterEach(() => vi.unstubAllGlobals())

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <ThemeProvider>
      <QueryClientProvider client={client}>
        <RefreshProvider>
          <MemoryRouter>
            <TopBar onOpenMenu={() => undefined} />
            <DashboardPage />
          </MemoryRouter>
        </RefreshProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

const title = (name: string) =>
  screen.findByRole('heading', { level: 1, name: new RegExp(`${name}$`) })
const panel = async (name: string) => within(await screen.findByRole('region', { name }))

describe('DashboardPage', () => {
  it('shows the measures of the machine and says when they were taken', async () => {
    show()
    expect(await title('Tout fonctionne')).toBeInTheDocument()
    expect(screen.getByText('nas')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Processeur : 21,4 %.*normal/ })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Mémoire : 50 %.*1 Go utilisés/ })).toBeInTheDocument()
    expect(await screen.findByText(/Données à jour, il y a/)).toBeInTheDocument()
  })

  it('leaves the Snap images out of the storage and says so', async () => {
    show()
    expect(await screen.findByRole('img', { name: /Stockage : 40 %/ })).toBeInTheDocument()
    expect(await screen.findByText(/1 image Snap non comptée/)).toBeInTheDocument()
  })

  it('shows no temperature gauge on a machine without sensor', async () => {
    show()
    await title('Tout fonctionne')
    expect(screen.queryByRole('img', { name: /Température/ })).not.toBeInTheDocument()
  })

  it('puts a critical alert first', async () => {
    answers['/alerts'] = { body: { alerts: [alert], nextCursor: null } }
    show()
    expect(await title('Une alerte critique')).toBeInTheDocument()
    const activity = await panel('Activité')
    expect(await activity.findByText('Disque presque plein')).toBeInTheDocument()
  })

  it('does not claim that all is well with a saturated processor and no rule for it', async () => {
    const saturated = samples.map((entry) =>
      entry.name === 'cpu.percent' ? { ...entry, value: 99 } : entry,
    )
    answers['/host/metrics/current'] = {
      body: { status: 'ok', lastSuccessAt: recordedAt, samples: saturated },
    }
    show()
    expect(await title('Processeur à surveiller')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Processeur : 99 %.*critique/ })).toBeInTheDocument()
  })

  it('never claims that all is well when the alerts are unreadable', async () => {
    answers['/alerts'] = failure(500, 'INTERNAL')
    show()
    expect(await title('Alertes illisibles')).toBeInTheDocument()
  })

  it('lists the containers, those with a problem first', async () => {
    answers['/containers'] = {
      body: {
        containers: [
          container('db', 'running', 'Up 2 hours'),
          container('web', 'running', 'Up 2 hours (unhealthy)'),
          container('job', 'exited', 'Exited (0) 2 days ago'),
        ],
        nextCursor: null,
      },
    }
    show()
    expect(await title('Un conteneur à vérifier')).toBeInTheDocument()
    const docker = await panel('Conteneurs Docker')
    const links = docker.getAllByRole('link').map((link) => link.getAttribute('href'))
    expect(links).toEqual(['/containers', '/containers/web', '/containers/db', '/containers/job'])
    expect(docker.getByText(/contrôle de santé en échec/)).toBeInTheDocument()
    expect(docker.getByText('3 conteneurs, 1 à vérifier')).toBeInTheDocument()
  })

  it('presents the container states as old when Docker is silent', async () => {
    answers['/dashboard'] = {
      body: dashboard({ status: 'unavailable', lastSuccessAt: earlier }),
    }
    answers['/containers'] = {
      body: { containers: [container('db', 'running', 'Up 2 hours')], nextCursor: null },
    }
    show()
    expect(await title('Docker ne répond pas')).toBeInTheDocument()
    const docker = await panel('Conteneurs Docker')
    expect(docker.getByRole('status')).toHaveTextContent('États connus il y a 30 min')
  })

  it('says it when a history cannot be read, and keeps the rest', async () => {
    answers['/host/metrics/'] = failure(500, 'METRICS_UNAVAILABLE')
    show()
    expect(await screen.findAllByText('Historique illisible')).not.toHaveLength(0)
    expect(screen.getByRole('img', { name: /Processeur : 21,4 %/ })).toBeInTheDocument()
  })

  it('gives the peak of the network whatever its direction', async () => {
    const eth0 = { interface: 'eth0' }
    const history = (name: string, value: number): Answer => ({
      body: { samples: [sample(name, value, 'bytes_per_second', eth0)], nextCursor: null },
    })
    answers['/host/metrics/network.rx_bytes_per_second'] = history(
      'network.rx_bytes_per_second',
      50_000,
    )
    answers['/host/metrics/network.tx_bytes_per_second'] = history(
      'network.tx_bytes_per_second',
      125_000,
    )
    show()
    const network = await panel('Réseau')
    expect(await network.findByText('1 Mbit/s')).toBeInTheDocument()
  })

  it('stays the same page while no security source is enabled', async () => {
    answers['/security/sources'] = {
      body: sourceList([securitySource({ enabled: false, status: 'disabled' })]),
    }
    show()
    await title('Tout fonctionne')
    expect(screen.queryByRole('region', { name: 'Sécurité' })).not.toBeInTheDocument()
    const requests = vi.mocked(fetch).mock.calls.map(([input]) => String(input))
    expect(requests.some((url) => url.includes('/security/sources'))).toBe(true)
    expect(requests.some((url) => url.includes('/security/overview'))).toBe(false)
  })

  it('adds what CrowdSec reports once it is connected', async () => {
    answers['/security/sources'] = {
      body: sourceList([securitySource()]),
    }
    answers['/security/overview'] = { body: securityOverview() }
    show()
    const section = await screen.findByRole('region', { name: 'Sécurité' })
    expect(await within(section).findByText('Décisions actives')).toBeInTheDocument()
    expect(within(section).getByRole('link', { name: /203\.0\.113\.45/ })).toBeInTheDocument()
  })

  it('shows Suricata alone, with its severities and its last detections', async () => {
    answers['/security/sources'] = { body: sourceList([syslogSource()]) }
    answers['/security/overview'] = {
      body: securityOverview({
        sources: [syslogSource()],
        crowdsec: null,
        suricata: suricataSummary,
        latestEvents: [suricataEvent()],
      }),
    }
    show()
    const section = within(await screen.findByRole('region', { name: 'Sécurité' }))
    const block = within(await section.findByRole('region', { name: 'Suricata' }))
    expect(block.getByText('171')).toBeInTheDocument()
    expect(section.getByRole('region', { name: 'Dernières détections' })).toHaveTextContent('log4j')
    expect(section.queryByRole('region', { name: 'CrowdSec' })).not.toBeInTheDocument()
    expect(section.queryByText(/Deux outils/)).not.toBeInTheDocument()
  })

  it('puts both tools side by side without adding them up as attacks', async () => {
    const both = [
      securitySource(),
      syslogSource({ status: 'error', failingSince: new Date().toISOString() }),
    ]
    answers['/security/sources'] = { body: sourceList(both) }
    const [timeline] = securityOverview().timelines
    answers['/security/overview'] = {
      body: securityOverview({
        sources: both,
        suricata: suricataSummary,
        timelines: [timeline, { ...timeline, sourceId: 'fw', total: 375 }],
        seriousEvents: { count: 6, events: [suricataEvent()] },
      }),
    }
    show()
    const section = within(await screen.findByRole('region', { name: 'Sécurité' }))
    const total = await section.findByRole('region', { name: '412 événements' })
    expect(total).toHaveTextContent('Deux outils peuvent signaler le même incident.')
    expect(section.getByText('1 source en erreur')).toBeInTheDocument()
    expect(section.getByRole('link', { name: 'Voir les 6' })).toBeInTheDocument()
    expect(section.getByRole('region', { name: 'CrowdSec' })).toBeInTheDocument()
    expect(section.getByRole('region', { name: 'Suricata' })).toBeInTheDocument()
  })

  it('offers only the ranges the retention covers', async () => {
    answers['/settings'] = { body: { metricsRetentionDays: 1 } }
    show()
    expect(await screen.findByText(/1 jour conservé/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '24 h' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: '7 j' })).not.toBeInTheDocument()
  })

  it('explains that nothing can be read and offers to try again', async () => {
    answers['/dashboard'] = failure(500, 'INTERNAL')
    show()
    expect(await screen.findByText('Supervision illisible')).toBeInTheDocument()
    answers['/dashboard'] = { body: dashboard() }
    await userEvent.click(screen.getByRole('button', { name: 'Réessayer' }))
    expect(await title('Tout fonctionne')).toBeInTheDocument()
  })

  it('keeps the last values, marked as old, when the Manager stops answering', async () => {
    show()
    await title('Tout fonctionne')
    for (const path of Object.keys(answers)) answers[path] = 'network-error'
    await userEvent.click(screen.getByRole('button', { name: /Actualiser maintenant/ }))
    expect(await title('Manager injoignable')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /Processeur : 21,4 %.*périmé/ })).toBeInTheDocument()
    expect(await screen.findByText(/Manager injoignable, il y a/)).toBeInTheDocument()
  })
})
