import { requestJSON } from './client'

/** Security module: sources, events and decisions (API_CONTRACTS.md § 4.15). */
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none'
export type SecuritySourceStatus = 'disabled' | 'pending' | 'ok' | 'error'
export type CrowdSecAccess = 'machine' | 'bouncer'
export type SecurityWindowName = '24h' | '7d' | '30d'

export type SecuritySourceSettings = {
  url: string
  machineId: string
  caCertificate: string
  allowPlainHttp: boolean
  intervalSeconds: number
}

export type SecuritySource = {
  id: string
  name: string
  type: 'crowdsec'
  enabled: boolean
  status: SecuritySourceStatus
  access: CrowdSecAccess
  /** Null for who cannot manage the sources. The secret is never served. */
  settings: SecuritySourceSettings | null
  lastSuccessAt: string | null
  failingSince: string | null
  lastError: string | null
  lastErrorStatus: number | null
  decisionsTruncated: boolean
}

export type SecuritySourceInput = {
  name: string
  type: 'crowdsec'
  enabled: boolean
  access: CrowdSecAccess
  settings: SecuritySourceSettings
  /** Absent: the stored secret is kept. */
  secret?: string
}

export type SecuritySourceList = {
  sources: SecuritySource[]
  secretsAvailable: boolean
  retentionDays: number
  maxEvents: number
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

export type SecurityEvent = {
  id: string
  sourceId: string
  sourceName: string
  sourceType: 'crowdsec'
  severity: SecuritySeverity
  title: string
  message: string | null
  scope: string | null
  address: string | null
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
  latestEvents: SecurityEvent[]
}

export type CrowdSecOverview = {
  window: SecurityWindow
  sources: SecuritySource[]
  timelines: SecurityTimeline[]
  summary: CrowdSecSummary | null
}

export type SourceTestStep = {
  name: 'address' | 'certificate' | 'authentication' | 'read'
  status: 'ok' | 'failed' | 'skipped'
  error: { code: string; status: number | null } | null
}

export type SourceTest = {
  ok: boolean
  steps: SourceTestStep[]
  alerts: number | null
  decisions: number | null
}

export type SecurityEventQuery = {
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

export function listSecurityEvents(
  query: SecurityEventQuery,
): Promise<{ events: SecurityEvent[]; nextCursor: string | null }> {
  const params = new URLSearchParams()
  if (query.severities?.length) params.set('severity', query.severities.join(','))
  for (const key of ['search', 'address', 'cursor'] as const) {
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
