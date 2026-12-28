import type {
  CrowdSecSummary,
  SecurityBar,
  SecurityDecision,
  SecurityEvent,
  SecurityOverview,
  SecuritySource,
} from '../lib/api/securityModule'

// Fixtures of the security module. Addresses of the documentation ranges only.

export function securitySource(overrides: Partial<SecuritySource> = {}): SecuritySource {
  return {
    id: 's1',
    name: 'LAPI locale',
    type: 'crowdsec',
    enabled: true,
    status: 'ok',
    access: 'machine',
    settings: {
      url: 'http://127.0.0.1:8080',
      machineId: 'monoops',
      caCertificate: '',
      allowPlainHttp: false,
      intervalSeconds: 60,
    },
    lastSuccessAt: new Date(Date.now() - 12_000).toISOString(),
    failingSince: null,
    lastError: null,
    lastErrorStatus: null,
    decisionsTruncated: false,
    ...overrides,
  }
}

export function securityBar(counts: Partial<SecurityBar> = {}): SecurityBar {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0, none: 0, ...counts }
}

export function securityEvent(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    id: 'e1',
    sourceId: 's1',
    sourceName: 'LAPI locale',
    sourceType: 'crowdsec',
    severity: 'none',
    title: 'crowdsecurity/ssh-bf',
    message: 'Ip 203.0.113.45 performed ssh-bf',
    scope: 'Ip',
    address: '203.0.113.45',
    country: null,
    asName: null,
    action: 'ban',
    eventCount: 6,
    occurredAt: new Date(Date.now() - 60_000).toISOString(),
    startedAt: null,
    receivedAt: new Date().toISOString(),
    ...overrides,
  }
}

export function securityDecision(overrides: Partial<SecurityDecision> = {}): SecurityDecision {
  return {
    id: 'd1',
    sourceId: 's1',
    sourceName: 'LAPI locale',
    type: 'ban',
    scope: 'Ip',
    value: '203.0.113.45',
    origin: 'crowdsec',
    scenario: 'crowdsecurity/ssh-bf',
    startedAt: null,
    expiresAt: new Date(Date.now() + 2 * 3600_000 + 5 * 60_000 + 30_000).toISOString(),
    endedAt: null,
    endReason: null,
    ...overrides,
  }
}

export const crowdSecSummary: CrowdSecSummary = {
  alerts: { total: 37, recent: 4, addresses: 11 },
  decisions: {
    active: 9,
    addresses: 6,
    otherTargets: 0,
    expired: 11,
    lifted: 3,
    truncated: false,
  },
  scenarios: [
    { name: 'crowdsecurity/ssh-bf', count: 12 },
    { name: 'crowdsecurity/http-probing', count: 6 },
  ],
}

export function securityOverview(overrides: Partial<SecurityOverview> = {}): SecurityOverview {
  return {
    window: {
      name: '24h',
      start: '2026-12-26T20:00:00Z',
      end: '2026-12-27T20:00:00Z',
      barSeconds: 3600,
    },
    sources: [securitySource()],
    timelines: [
      {
        sourceId: 's1',
        total: 37,
        bars: Array.from({ length: 24 }, (_, index) =>
          securityBar({ none: index === 0 ? 14 : index }),
        ).map((bar, index) =>
          index > 6 ? securityBar() : index === 6 ? securityBar({ none: 8 }) : bar,
        ),
      },
    ],
    crowdsec: crowdSecSummary,
    latestEvents: [securityEvent()],
    ...overrides,
  }
}
