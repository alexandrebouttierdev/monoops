import type {
  CrowdSecSummary,
  RankedSignature,
  SecurityBar,
  SecurityDecision,
  SecurityEvent,
  SecurityOverview,
  SecuritySource,
  SecuritySourceList,
  SecuritySourceSettings,
  SourceTest,
  SuricataOverview,
  SuricataSummary,
} from '../lib/api/securityModule'

// Fixtures of the security module. Addresses of the documentation ranges only.

const noSettings: SecuritySourceSettings = {
  url: '',
  machineId: '',
  caCertificate: '',
  allowPlainHttp: false,
  intervalSeconds: 0,
  path: '',
  protocol: '',
  port: 0,
  senders: [],
  certificate: '',
  eventTypes: [],
}

export function securitySource(overrides: Partial<SecuritySource> = {}): SecuritySource {
  return {
    id: 's1',
    name: 'LAPI locale',
    type: 'crowdsec',
    enabled: true,
    status: 'ok',
    access: 'machine',
    protocol: null,
    eventTypes: [],
    settings: {
      ...noSettings,
      url: 'http://127.0.0.1:8080',
      machineId: 'monoops',
      intervalSeconds: 60,
    },
    lastSuccessAt: new Date(Date.now() - 12_000).toISOString(),
    lastReceivedAt: null,
    failingSince: null,
    lastError: null,
    lastErrorStatus: null,
    decisionsTruncated: false,
    sensor: null,
    certificateExpiresAt: null,
    ...overrides,
  }
}

/** A firewall that sends its events; `settings` completes the usual ones. */
export function syslogSource(
  overrides: Partial<Omit<SecuritySource, 'settings'>> & {
    settings?: Partial<SecuritySourceSettings>
  } = {},
): SecuritySource {
  const { settings, ...rest } = overrides
  return securitySource({
    id: 'fw',
    name: 'Pare-feu',
    type: 'suricata',
    access: 'syslog',
    protocol: 'tls',
    lastReceivedAt: new Date(Date.now() - 40_000).toISOString(),
    certificateExpiresAt: '2036-12-28T10:00:00Z',
    ...rest,
    settings: {
      ...noSettings,
      protocol: 'tls',
      port: 6514,
      senders: ['192.0.2.1'],
      certificate: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
      ...settings,
    },
  })
}

/** An EVE file of this machine. */
export function eveSource(overrides: Partial<SecuritySource> = {}): SecuritySource {
  return securitySource({
    id: 'eve',
    name: 'Suricata local',
    type: 'suricata',
    access: 'file',
    settings: { ...noSettings, path: '/var/log/suricata/eve.json' },
    lastReceivedAt: new Date(Date.now() - 40_000).toISOString(),
    ...overrides,
  })
}

export function sourceList(
  sources: SecuritySource[],
  overrides: Partial<SecuritySourceList> = {},
): SecuritySourceList {
  return {
    sources,
    secretsAvailable: true,
    retentionDays: 30,
    maxEvents: 50_000,
    maxRecords: 50_000,
    eveDirectories: ['/var/log/suricata'],
    syslogEnabled: true,
    ...overrides,
  }
}

export function sourceTest(overrides: Partial<SourceTest> = {}): SourceTest {
  return {
    ok: true,
    steps: [],
    alerts: null,
    decisions: null,
    lines: null,
    certificateExpiresAt: null,
    lastReceivedAt: null,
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
    kind: 'alert',
    severity: 'none',
    title: 'crowdsecurity/ssh-bf',
    message: 'Ip 203.0.113.45 performed ssh-bf',
    category: null,
    signatureId: null,
    toolSeverity: null,
    scope: 'Ip',
    address: '203.0.113.45',
    port: null,
    targetAddress: null,
    targetPort: null,
    protocol: null,
    appProtocol: null,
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

export function suricataEvent(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return securityEvent({
    id: 'n1',
    sourceId: 'fw',
    sourceName: 'Pare-feu',
    sourceType: 'suricata',
    severity: 'critical',
    title: 'ET EXPLOIT Apache log4j RCE Attempt (http ldap)',
    message: 'GET example.org/',
    category: 'Attempted Administrator Privilege Gain',
    signatureId: 2034647,
    toolSeverity: 1,
    port: 51234,
    targetAddress: '192.0.2.10',
    targetPort: 443,
    protocol: 'TCP',
    appProtocol: 'http',
    action: 'allowed',
    eventCount: null,
    ...overrides,
  })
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

const signature = (
  name: string,
  severity: RankedSignature['severity'],
  count: number,
  category: string | null = 'Misc Attack',
): RankedSignature => ({ name, category, severity, count, lastAt: '2026-12-27T19:31:00Z' })

export const suricataSummary: SuricataSummary = {
  alerts: {
    total: 375,
    recent: 8,
    severities: securityBar({ critical: 1, high: 5, medium: 171, low: 189, info: 9 }),
    signatures: 23,
    categories: 8,
    addresses: 41,
    protocols: 2,
  },
  signatures: [
    signature('ET CINS Active Threat Intelligence Poor Reputation IP group 12', 'medium', 92),
    signature('SURICATA STREAM Packet with invalid timestamp', 'low', 84, null),
  ],
  categories: [
    { name: 'Misc Attack', count: 144 },
    { name: '', count: 7 },
  ],
  addresses: [{ name: '203.0.113.45', count: 61 }],
  protocols: [
    { name: 'http', count: 300 },
    { name: 'TCP', count: 75 },
  ],
  lastAlertAt: '2026-12-27T19:59:20Z',
}

export function suricataOverview(overrides: Partial<SuricataOverview> = {}): SuricataOverview {
  return {
    window: securityOverview().window,
    sources: [syslogSource()],
    timelines: [
      {
        sourceId: 'fw',
        total: 375,
        bars: [
          securityBar({ critical: 1, high: 5, medium: 171, low: 189, info: 9 }),
          ...Array.from({ length: 23 }, () => securityBar()),
        ],
      },
    ],
    summary: suricataSummary,
    latestEvents: [suricataEvent()],
    intake: [{ sourceId: 'fw', received: 375, unreadable: 0, dropped: 0, refused: 0 }],
    records: {},
    ...overrides,
  }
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
    suricata: null,
    latestEvents: [securityEvent()],
    seriousEvents: { count: 0, events: [] },
    ...overrides,
  }
}
