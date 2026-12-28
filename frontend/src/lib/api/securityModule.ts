import { requestJSON } from './client'

/** Security module: sources, events and decisions (API_CONTRACTS.md § 4.15). */
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none'
export type SecuritySourceStatus = 'disabled' | 'pending' | 'ok' | 'error'
export type SecuritySourceType = 'crowdsec' | 'suricata'
export type CrowdSecAccess = 'machine' | 'bouncer'
export type SuricataAccess = 'file' | 'syslog'
export type SecuritySourceAccess = CrowdSecAccess | SuricataAccess
export type SyslogProtocol = 'tls' | 'tcp' | 'udp'
/** Types of EVE events a Suricata source may keep besides its alerts. */
export type SuricataEventType = 'anomaly' | 'dns' | 'http' | 'tls' | 'flow' | 'stats'
/** An alert, or a record of the traffic, which is not one. */
export type SecurityRecordKind = Exclude<SuricataEventType, 'stats'>
export type SecurityEventKind = 'alert' | SecurityRecordKind
export type SecurityWindowName = '24h' | '7d' | '30d'

/** Settings of every type of source; the ones a source does not use are empty. */
export type SecuritySourceSettings = {
  url: string
  machineId: string
  caCertificate: string
  allowPlainHttp: boolean
  intervalSeconds: number
  path: string
  protocol: SyslogProtocol | ''
  port: number
  senders: string[]
  certificate: string
  eventTypes: SuricataEventType[]
}

/** Last report of Suricata on itself, counted from its start. */
export type SuricataSensor = {
  reportedAt: string
  uptimeSeconds: number
  packets: number
  dropped: number
}

export type SecuritySource = {
  id: string
  name: string
  type: SecuritySourceType
  enabled: boolean
  status: SecuritySourceStatus
  access: SecuritySourceAccess
  /** Null for a source that opens no port. */
  protocol: SyslogProtocol | null
  eventTypes: SuricataEventType[]
  /** Null for who cannot manage the sources. The secret is never served. */
  settings: SecuritySourceSettings | null
  lastSuccessAt: string | null
  /** When Suricata last wrote or sent something. */
  lastReceivedAt: string | null
  failingSince: string | null
  lastError: string | null
  lastErrorStatus: number | null
  decisionsTruncated: boolean
  sensor: SuricataSensor | null
  certificateExpiresAt: string | null
}

export type SecuritySourceInput = {
  name: string
  type: SecuritySourceType
  enabled: boolean
  access: SecuritySourceAccess
  settings: Partial<SecuritySourceSettings>
  /** Absent: the stored secret is kept. */
  secret?: string
  /** Asks for a new certificate, made for the address the senders use. */
  certificateName?: string
}

export type SecuritySourceList = {
  sources: SecuritySource[]
  secretsAvailable: boolean
  retentionDays: number
  maxEvents: number
  /** The records of the traffic have their own limit. */
  maxRecords: number
  /** Where an EVE file may be; empty for who cannot manage the sources. */
  eveDirectories: string[]
  /** Whether the configuration of the machine lets a source open a port. */
  syslogEnabled: boolean
}

export type SecurityWindow = {
  name: SecurityWindowName
  start: string
  end: string
  barSeconds: number
}

export type SecurityBar = Record<SecuritySeverity, number>

/** Events of a source per bar; a source never read has no timeline. */
export type SecurityTimeline = { sourceId: string; total: number; bars: SecurityBar[] }

export type RankedItem = { name: string; count: number }

/** Null alerts or decisions are not known, which is not zero. */
export type CrowdSecSummary = {
  alerts: { total: number; recent: number; addresses: number } | null
  decisions: {
    active: number
    addresses: number
    otherTargets: number
    expired: number
    lifted: number
    truncated: boolean
  } | null
  scenarios: RankedItem[]
}

export type RankedSignature = {
  name: string
  category: string | null
  severity: SecuritySeverity
  lastAt: string
  count: number
}

/** Null alerts are not known, which is not zero. */
export type SuricataSummary = {
  alerts: {
    total: number
    recent: number
    severities: SecurityBar
    signatures: number
    categories: number
    addresses: number
    protocols: number
  } | null
  signatures: RankedSignature[]
  categories: RankedItem[]
  addresses: RankedItem[]
  protocols: RankedItem[]
  lastAlertAt: string | null
}

/** What a source received on the period, whatever was kept of it. */
export type SourceIntake = {
  sourceId: string
  received: number
  unreadable: number
  dropped: number
  refused: number
}

export type SecurityEvent = {
  id: string
  sourceId: string
  sourceName: string
  sourceType: SecuritySourceType
  kind: SecurityEventKind
  severity: SecuritySeverity
  title: string
  message: string | null
  category: string | null
  signatureId: number | null
  /** The severity as the tool writes it. */
  toolSeverity: number | null
  scope: string | null
  address: string | null
  port: number | null
  targetAddress: string | null
  targetPort: number | null
  protocol: string | null
  appProtocol: string | null
  country: string | null
  asName: string | null
  action: string | null
  eventCount: number | null
  occurredAt: string
  startedAt: string | null
  receivedAt: string
}

/** raw: the original JSON, null for who may not read it. */
export type SecurityEventDetail = SecurityEvent & { raw: unknown }

export type SecurityDecision = {
  id: string
  sourceId: string
  sourceName: string
  type: string
  scope: string | null
  value: string
  origin: string | null
  scenario: string | null
  startedAt: string | null
  expiresAt: string
  endedAt: string | null
  endReason: string | null
}

export type SecurityOverview = {
  window: SecurityWindow
  sources: SecuritySource[]
  timelines: SecurityTimeline[]
  crowdsec: CrowdSecSummary | null
  suricata: SuricataSummary | null
  latestEvents: SecurityEvent[]
  /** Critical and high events of the period: their number and the last ones. */
  seriousEvents: { count: number; events: SecurityEvent[] }
}

export type CrowdSecOverview = {
  window: SecurityWindow
  sources: SecuritySource[]
  timelines: SecurityTimeline[]
  summary: CrowdSecSummary | null
}

export type SuricataOverview = {
  window: SecurityWindow
  sources: SecuritySource[]
  timelines: SecurityTimeline[]
  summary: SuricataSummary | null
  latestEvents: SecurityEvent[]
  intake: SourceIntake[]
  records: Partial<Record<SecurityRecordKind, number>>
}

export type SourceTestStep = {
  name:
    | 'address'
    | 'certificate'
    | 'authentication'
    | 'read'
    | 'file'
    | 'permission'
    | 'format'
    | 'port'
    | 'message'
  /** waiting: nothing came yet, which is not a failure. */
  status: 'ok' | 'failed' | 'skipped' | 'waiting'
  error: { code: string; status: number | null } | null
}

export type SourceTest = {
  ok: boolean
  steps: SourceTestStep[]
  alerts: number | null
  decisions: number | null
  /** EVE events read at the end of a file. */
  lines: number | null
  certificateExpiresAt: string | null
  lastReceivedAt: string | null
}

export type SecurityEventQuery = {
  sourceType?: SecuritySourceType
  kinds?: SecurityEventKind[]
  severities?: SecuritySeverity[]
  search?: string
  address?: string
  from?: Date
  to?: Date
  cursor?: string
  limit?: number
}

const base = '/api/v1/security'

export function getSecurityOverview(window: SecurityWindowName): Promise<SecurityOverview> {
  return requestJSON<SecurityOverview>(`${base}/overview?window=${window}`)
}

export function getCrowdSecOverview(window: SecurityWindowName): Promise<CrowdSecOverview> {
  return requestJSON<CrowdSecOverview>(`${base}/crowdsec?window=${window}`)
}

export function getSuricataOverview(window: SecurityWindowName): Promise<SuricataOverview> {
  return requestJSON<SuricataOverview>(`${base}/suricata?window=${window}`)
}

export function listSecurityEvents(
  query: SecurityEventQuery,
): Promise<{ events: SecurityEvent[]; nextCursor: string | null }> {
  const params = new URLSearchParams()
  if (query.severities?.length) params.set('severity', query.severities.join(','))
  if (query.kinds?.length) params.set('kind', query.kinds.join(','))
  for (const key of ['sourceType', 'search', 'address', 'cursor'] as const) {
    const value = query[key]
    if (value) params.set(key, value)
  }
  if (query.from) params.set('from', query.from.toISOString())
  if (query.to) params.set('to', query.to.toISOString())
  if (query.limit) params.set('limit', String(query.limit))
  return requestJSON(`${base}/events?${params.toString()}`)
}

export async function getSecurityEvent(id: string): Promise<SecurityEventDetail> {
  const body = await requestJSON<{ event: SecurityEventDetail }>(
    `${base}/events/${encodeURIComponent(id)}`,
  )
  return body.event
}

export function listSecurityDecisions(
  cursor?: string,
): Promise<{ decisions: SecurityDecision[]; nextCursor: string | null }> {
  const params = new URLSearchParams({ state: 'active', limit: '20' })
  if (cursor) params.set('cursor', cursor)
  return requestJSON(`${base}/decisions?${params.toString()}`)
}

export function listSecuritySources(): Promise<SecuritySourceList> {
  return requestJSON<SecuritySourceList>(`${base}/sources`)
}

export async function createSecuritySource(input: SecuritySourceInput): Promise<SecuritySource> {
  const body = await requestJSON<{ source: SecuritySource }>(`${base}/sources`, {
    method: 'POST',
    body: JSON.stringify(input),
  })
  return body.source
}

export async function updateSecuritySource(
  id: string,
  input: SecuritySourceInput,
): Promise<SecuritySource> {
  const body = await requestJSON<{ source: SecuritySource }>(
    `${base}/sources/${encodeURIComponent(id)}`,
    { method: 'PUT', body: JSON.stringify(input) },
  )
  return body.source
}

export async function deleteSecuritySource(id: string): Promise<void> {
  await requestJSON<{ deleted: boolean }>(`${base}/sources/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  })
}

/** Checks typed values, or the stored source when only its id is given. */
export async function testSecuritySource(
  id: string | null,
  input?: SecuritySourceInput,
): Promise<SourceTest> {
  const path = id ? `${base}/sources/${encodeURIComponent(id)}/test` : `${base}/sources/test`
  const body = await requestJSON<{ test: SourceTest }>(path, {
    method: 'POST',
    ...(input ? { body: JSON.stringify(input) } : {}),
  })
  return body.test
}

export function updateSecurityRetention(retentionDays: number): Promise<{ retentionDays: number }> {
  return requestJSON(`${base}/retention`, {
    method: 'PUT',
    body: JSON.stringify({ retentionDays }),
  })
}
