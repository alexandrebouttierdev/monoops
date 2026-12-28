import type { StatusTone } from '../components/ui/StatusDot'
import type { SecuritySourceValues } from '../schemas/securitySource'
import type {
  CrowdSecAccess,
  CrowdSecSummary,
  RankedItem,
  SecurityDecision,
  SecurityEvent,
  SecuritySeverity,
  SecuritySource,
  SecuritySourceInput,
  SecurityTimeline,
  SecurityWindow,
  SecurityWindowName,
  SourceTest,
  SourceTestStep,
} from './api/securityModule'
import { formatCount, formatDateTime, formatDay, formatShortTime } from './format'

const minute = 60
const hour = 3600
const day = 86_400

export const securityWindows: ReadonlyArray<{ value: SecurityWindowName; label: string }> = [
  { value: '24h', label: '24 h' },
  { value: '7d', label: '7 j' },
  { value: '30d', label: '30 j' },
]

/** "24 h", as in "sur 24 h". */
export function windowLabel(name: SecurityWindowName): string {
  return securityWindows.find((window) => window.value === name)?.label ?? name
}

/** Start of a period of the event list; the list is not cut into bars. */
export function windowStart(name: SecurityWindowName, now: Date): Date {
  const days = { '24h': 1, '7d': 7, '30d': 30 }[name]
  return new Date(now.getTime() - days * day * 1000)
}

/** "3 alertes", "1 alerte", "0 alerte". */
export function plural(count: number, singular: string, many = `${singular}s`): string {
  return `${formatCount(count)} ${count > 1 ? many : singular}`
}

export type SeverityLook = { label: string; tone: 'danger' | 'warning' | 'info' | 'neutral' } & (
  { known: true; filled: boolean; strong: boolean } | { known: false }
)

const severityLooks: Record<SecuritySeverity, SeverityLook> = {
  critical: { label: 'Critique', tone: 'danger', known: true, filled: true, strong: true },
  high: { label: 'Élevée', tone: 'danger', known: true, filled: false, strong: true },
  medium: { label: 'Moyenne', tone: 'warning', known: true, filled: true, strong: false },
  low: { label: 'Faible', tone: 'neutral', known: true, filled: false, strong: false },
  info: { label: 'Information', tone: 'info', known: true, filled: false, strong: false },
  none: { label: 'Sans sévérité', tone: 'neutral', known: false },
}

export function severityLook(severity: SecuritySeverity): SeverityLook {
  return severityLooks[severity]
}

export type SeverityFilter = 'all' | 'severe' | 'medium' | 'low' | 'info' | 'none'

export const severityFilters: ReadonlyArray<{ value: SeverityFilter; label: string }> = [
  { value: 'all', label: 'Toutes les sévérités' },
  { value: 'severe', label: 'Critique et élevée' },
  { value: 'medium', label: 'Moyenne' },
  { value: 'low', label: 'Faible' },
  { value: 'info', label: 'Information' },
  { value: 'none', label: 'Sans sévérité' },
]

export function filterSeverities(filter: SeverityFilter): SecuritySeverity[] {
  if (filter === 'all') return []
  return filter === 'severe' ? ['critical', 'high'] : [filter]
}

/** Severities of a rule on the events, from the least to the most open. */
export const ruleSeverityOptions: ReadonlyArray<{ value: string; label: string }> = [
  { value: '', label: 'Toutes, avec ou sans sévérité' },
  { value: 'critical', label: 'Critique' },
  { value: 'high', label: 'Élevée et plus grave' },
  { value: 'medium', label: 'Moyenne et plus grave' },
  { value: 'low', label: 'Faible et plus grave' },
  { value: 'info', label: 'Information et plus grave' },
  { value: 'none', label: 'Sans sévérité' },
]

/** A duration to its two main units: "21 h 40", "3 j 4 h", "48 min", "12 s". */
export function shortDuration(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds))
  if (total < minute) return `${total} s`
  if (total < hour) return `${Math.floor(total / minute)} min`
  if (total < day) {
    const minutes = Math.floor((total % hour) / minute)
    return `${Math.floor(total / hour)} h${minutes > 0 ? ` ${String(minutes).padStart(2, '0')}` : ''}`
  }
  const hours = Math.floor((total % day) / hour)
  return `${formatCount(Math.floor(total / day))} j${hours > 0 ? ` ${hours} h` : ''}`
}

function secondsSince(value: string, now: Date): number {
  return (now.getTime() - Date.parse(value)) / 1000
}

/** The time alone today, the date before. */
export function eventTime(value: string, now: Date): string {
  const date = new Date(value)
  return date.toDateString() === now.toDateString()
    ? formatShortTime(date)
    : `${formatDay(value)}, ${formatShortTime(date)}`
}

// ---- Sources ----

const accessLabels: Record<CrowdSecAccess, string> = {
  machine: 'CrowdSec, compte Machine',
  bouncer: 'CrowdSec, clé Bouncer',
}

export function sourceKind(source: SecuritySource): string {
  return accessLabels[source.access]
}

export type SourceState = {
  tone: StatusTone
  label: string
  /** Since when, or how old the last reading is. */
  detail: string
}

export function sourceState(source: SecuritySource, now: Date): SourceState {
  switch (source.status) {
    case 'disabled':
      return { tone: 'neutral', label: 'Désactivée', detail: 'plus lue' }
    case 'pending':
      return { tone: 'neutral', label: 'Première lecture', detail: 'en cours' }
    case 'error':
      return {
        tone: 'danger',
        label: 'En erreur',
        detail: source.failingSince
          ? `depuis ${shortDuration(secondsSince(source.failingSince, now))}`
          : '',
      }
    case 'ok':
      return {
        tone: 'success',
        label: 'À jour',
        detail: source.lastSuccessAt
          ? `lue il y a ${shortDuration(secondsSince(source.lastSuccessAt, now))}`
          : '',
      }
  }
}

/** State of the sources of one tool, in one line. */
export function toolState(sources: SecuritySource[], now: Date): SourceState {
  const enabled = sources.filter((source) => source.enabled)
  const failing = enabled.filter((source) => source.status === 'error')
  if (enabled.length === 0) return { tone: 'neutral', label: 'Désactivée', detail: '' }
  if (failing.length > 0) {
    const since = failing.map((source) => source.failingSince ?? '').sort()[0]
    const age = since ? ` depuis ${shortDuration(secondsSince(since, now))}` : ''
    return {
      tone: 'danger',
      label:
        failing.length === enabled.length
          ? `Injoignable${age}`
          : `${plural(failing.length, 'source')} sur ${enabled.length} en erreur`,
      detail: '',
    }
  }
  if (enabled.some((source) => source.status === 'pending'))
    return { tone: 'neutral', label: 'Première lecture', detail: '' }
  const oldest = enabled.map((source) => source.lastSuccessAt ?? '').sort()[0]
  return {
    tone: 'success',
    label: `À jour, il y a ${shortDuration(secondsSince(oldest, now))}`,
    detail: '',
  }
}

export type SourceProblem = { title: string; remedy: string }

const problems: Record<string, SourceProblem> = {
  unknown_host: {
    title: 'Nom introuvable',
    remedy:
      'Le nom de l’adresse n’est connu ni du réseau ni du DNS de cette machine. Vérifiez-le, ou utilisez une adresse IP.',
  },
  address_refused: {
    title: 'Adresse refusée par MonoOps',
    remedy:
      'Cette adresse est réservée à des services internes que MonoOps ne contacte jamais. Utilisez l’adresse réelle de la LAPI.',
  },
  connection: {
    title: 'Connexion impossible',
    remedy:
      'Rien ne répond à cette adresse et à ce port. Vérifiez que la LAPI est démarrée, qu’elle écoute sur cette adresse, et qu’aucun pare-feu ne bloque le port.',
  },
  timeout: {
    title: 'Aucune réponse',
    remedy:
      'La LAPI n’a pas répondu à temps. Un pare-feu qui jette les paquets donne le même résultat.',
  },
  tls: {
    title: 'Certificat refusé',
    remedy:
      'Le certificat est expiré, ne porte pas ce nom, ou vient d’une autorité inconnue. Pour une autorité privée, collez son certificat dans la source.',
  },
  redirect: {
    title: 'Redirection refusée',
    remedy:
      'La LAPI renvoie vers une autre adresse. MonoOps ne la suit pas, pour ne pas y envoyer l’identifiant : saisissez l’adresse finale.',
  },
  authentication: {
    title: 'Identifiants refusés',
    remedy:
      'L’identifiant, le mot de passe ou la clé n’est pas accepté, ou le compte a été supprimé dans CrowdSec. Créez-en un nouveau, puis modifiez la source.',
  },
  forbidden: {
    title: 'Accès refusé',
    remedy:
      'Le compte est reconnu, mais CrowdSec refuse cette lecture. Vérifiez le type d’accès choisi : compte Machine ou clé Bouncer.',
  },
  http_status: {
    title: 'Réponse en erreur',
    remedy: 'La LAPI répond par une erreur. Son journal en donne la cause.',
  },
  invalid_response: {
    title: 'Réponse inattendue',
    remedy:
      'Ce qui répond à cette adresse ne parle pas comme la LAPI de CrowdSec. Vérifiez l’adresse et le port.',
  },
  secrets: {
    title: 'Secret illisible',
    remedy:
      'La clé du coffre a changé ou manque : le secret de cette source ne peut plus être lu. Modifiez la source et saisissez-le à nouveau.',
  },
}

export function sourceProblem(code: string | null, status: number | null): SourceProblem {
  const problem = problems[code ?? ''] ?? {
    title: 'Lecture impossible',
    remedy: 'Testez la source pour connaître l’étape qui échoue.',
  }
  return code === 'http_status' && status
    ? { ...problem, title: `${problem.title} (${status})` }
    : problem
}

// ---- Bars ----

export type BarLevel = 'severe' | 'medium' | 'other'
export type BarPart = { level: BarLevel; count: number; share: number }
export type EventBar = { key: number; period: string; parts: BarPart[]; total: number }

export type BarSeries = {
  sourceId: string
  name: string
  total: string
  /** The tool gives no severity: said once instead of a legend. */
  withoutSeverity: boolean
  max: number
  bars: EventBar[]
  /** The chart in one sentence, for who does not see it. */
  summary: string
}

const levels: Record<BarLevel, SecuritySeverity[]> = {
  severe: ['critical', 'high'],
  medium: ['medium'],
  other: ['low', 'info', 'none'],
}

function barPeriod(start: number, barSeconds: number): string {
  const from = new Date(start)
  const to = new Date(start + barSeconds * 1000)
  return barSeconds < day
    ? `${formatDay(from.toISOString())}, ${formatShortTime(from)} à ${formatShortTime(to)}`
    : `${formatDateTime(from)} au ${formatDateTime(to)}`
}

const barUnits: Record<SecurityWindowName, { title: string; per: string; within: string }> = {
  '24h': { title: 'par heure', per: 'en une heure', within: 'sur 24 heures' },
  '7d': { title: 'par tranche de 6 heures', per: 'en six heures', within: 'sur 7 jours' },
  '30d': { title: 'par jour', per: 'en un jour', within: 'sur 30 jours' },
}

export function barUnit(name: SecurityWindowName): string {
  return barUnits[name].title
}

/** One series per source, each with its own scale. */
export function barSeries(
  timelines: SecurityTimeline[],
  sources: SecuritySource[],
  window: SecurityWindow,
): BarSeries[] {
  const start = Date.parse(window.start)
  const unit = barUnits[window.name]
  return timelines.map((timeline) => {
    const totals = timeline.bars.map((bar) =>
      Object.values(bar).reduce((sum, count) => sum + count, 0),
    )
    const max = Math.max(0, ...totals)
    const name = sources.find((source) => source.id === timeline.sourceId)?.name ?? 'Source'
    const total = plural(timeline.total, 'alerte')
    return {
      sourceId: timeline.sourceId,
      name,
      total,
      withoutSeverity: timeline.bars.every((bar) =>
        Object.entries(bar).every(([severity, count]) => severity === 'none' || count === 0),
      ),
      max,
      bars: timeline.bars.map((bar, index) => {
        const key = start + index * window.barSeconds * 1000
        return {
          key,
          period: barPeriod(key, window.barSeconds),
          total: totals[index],
          parts: (Object.keys(levels) as BarLevel[])
            .map((level) => {
              const count = levels[level].reduce((sum, severity) => sum + bar[severity], 0)
              return { level, count, share: max > 0 ? count / max : 0 }
            })
            .filter((part) => part.count > 0),
        }
      }),
      summary:
        `${name}, ${total} ${unit.within}` +
        (max > 0 ? `, au plus ${formatCount(max)} ${unit.per}` : ''),
    }
  })
}

/** Written under the bars: `count` labels, each at the start of its slot. */
export function barTicks(window: SecurityWindow, count: number): string[] {
  const start = Date.parse(window.start)
  const span = Date.parse(window.end) - start
  return Array.from({ length: count }, (_, index) => {
    const date = new Date(start + (span * index) / count)
    return window.name === '24h' ? formatShortTime(date) : formatDay(date.toISOString())
  })
}

export function rankedItems(items: RankedItem[], limit: number) {
  const max = Math.max(1, ...items.map((item) => item.count))
  return items
    .slice(0, limit)
    .map((item) => ({ ...item, value: formatCount(item.count), share: item.count / max }))
}

// ---- Summaries ----

/** Events of the period, by weight; null while no source was ever read. */
export function eventTotals(
  timelines: SecurityTimeline[],
): { total: number; critical: number; high: number } | null {
  if (timelines.length === 0) return null
  const totals = { total: 0, critical: 0, high: 0 }
  for (const timeline of timelines) {
    totals.total += timeline.total
    for (const bar of timeline.bars) {
      totals.critical += bar.critical
      totals.high += bar.high
    }
  }
  return totals
}

export type Headline = { title: string; text: string }

/** What the overview says first. */
export function overviewHeadline(overview: {
  window: SecurityWindow
  sources: SecuritySource[]
  timelines: SecurityTimeline[]
  crowdsec: CrowdSecSummary | null
}): Headline {
  const during = `sur ${windowLabel(overview.window.name)}`
  const enabled = overview.sources.filter((source) => source.enabled)
  const totals = eventTotals(overview.timelines)
  if (enabled.length === 0)
    return {
      title: 'Aucune source active',
      text: 'Toutes les sources sont désactivées : rien de nouveau n’est lu.',
    }
  if (totals && totals.critical + totals.high > 0)
    return {
      title: `${plural(totals.critical + totals.high, 'événement grave', 'événements graves')} ${during}`,
      text: `${plural(totals.critical, 'critique')} et ${plural(totals.high, 'élevé')}.`,
    }
  if (totals)
    return {
      title: `${totals.total > 0 ? plural(totals.total, 'événement') : 'Aucun événement'} ${during}`,
      text:
        totals.total > 0
          ? 'CrowdSec ne donne pas de sévérité à ses alertes : MonoOps ne les classe pas.'
          : 'Les sources ont répondu et n’ont rien signalé sur la période.',
    }
  if (overview.crowdsec?.decisions)
    return {
      title: decisionsHeadline(overview.crowdsec),
      text: 'Une clé Bouncer ne donne que les décisions. Un compte Machine donne aussi les alertes.',
    }
  if (enabled.some((source) => source.status === 'pending'))
    return {
      title: 'Première lecture en cours',
      text: 'Les premiers nombres arrivent dans moins d’une minute.',
    }
  return {
    title: 'Aucune source n’a pu être lue',
    text: 'MonoOps ne sait pas encore ce que vos outils ont signalé.',
  }
}

export function decisionsHeadline(summary: CrowdSecSummary | null): string {
  const decisions = summary?.decisions
  if (!decisions) return 'CrowdSec'
  if (decisions.active === 0) return 'Aucune décision active'
  const active = plural(decisions.active, 'décision active', 'décisions actives')
  const targets = [
    decisions.addresses > 0 && plural(decisions.addresses, 'adresse'),
    decisions.otherTargets > 0 && plural(decisions.otherTargets, 'autre cible', 'autres cibles'),
  ].filter(Boolean)
  return `${decisions.truncated ? 'Au moins ' : ''}${active} sur ${targets.join(' et ')}`
}

export type Figure = { label: string; value: string; detail: string }

/**
 * Figures of CrowdSec. An unknown number is a dash with its reason; the ones
 * of a source that stopped answering are dated instead of passing for now.
 */
export function crowdSecFigures(
  summary: CrowdSecSummary,
  sources: SecuritySource[],
  now: Date,
): { figures: Figure[]; stale: boolean } {
  const enabled = sources.filter((source) => source.enabled)
  const failing = enabled.filter((source) => source.status === 'error' && source.lastSuccessAt)
  const stale = failing.length > 0 && failing.length === enabled.length
  const readAt = failing.map((source) => source.lastSuccessAt ?? '').sort()[0]
  const dated = (detail: string) => (stale ? `relevé à ${eventTime(readAt, now)}` : detail)
  const unread = enabled.some((source) => source.access === 'machine')
    ? 'pas encore lues'
    : 'non accessibles'
  const { alerts, decisions } = summary
  return {
    stale,
    figures: [
      {
        label: 'Alertes',
        value: formatCount(alerts?.total),
        detail: alerts ? dated(`dont ${formatCount(alerts.recent)} depuis une heure`) : unread,
      },
      {
        label: 'Décisions actives',
        value: formatCount(decisions?.active),
        detail: decisions ? dated('en ce moment') : 'pas encore lues',
      },
      {
        label: 'IP concernées',
        value: formatCount(decisions?.addresses),
        detail: decisions ? dated('par ces décisions') : 'pas encore lues',
      },
    ],
  }
}

/** The five figures of the CrowdSec page. */
export function crowdSecDetailFigures(
  summary: CrowdSecSummary,
  sources: SecuritySource[],
  window: SecurityWindowName,
  now: Date,
): { figures: Figure[]; stale: boolean } {
  const { figures, stale } = crowdSecFigures(summary, sources, now)
  const [alerts, active, addresses] = figures
  const during = `sur ${windowLabel(window)}`
  const { alerts: counts, decisions } = summary
  return {
    stale,
    figures: [
      alerts,
      {
        label: 'Adresses signalées',
        value: formatCount(counts?.addresses),
        detail: counts ? (stale ? alerts.detail : `uniques, ${during}`) : alerts.detail,
      },
      active,
      {
        label: 'Adresses sous décision',
        value: addresses.value,
        detail: stale || !decisions ? addresses.detail : 'uniques',
      },
      {
        label: 'Décisions terminées',
        value: decisions ? formatCount(decisions.expired + decisions.lifted) : '—',
        detail: decisions
          ? `${plural(decisions.expired, 'expirée')}, ${plural(decisions.lifted, 'levée')} ${during}`
          : 'pas encore lues',
      },
    ],
  }
}

/** View model of the CrowdSec block of the overview and of the dashboard. */
export function crowdSecBlock(
  overview: { sources: SecuritySource[]; crowdsec: CrowdSecSummary | null },
  now: Date,
) {
  const { crowdsec } = overview
  if (!crowdsec) return null
  const sources = overview.sources.filter((source) => source.type === 'crowdsec')
  const bouncerOnly = sources.every((source) => !source.enabled || source.access === 'bouncer')
  return {
    state: toolState(sources, now),
    /** Nothing was read yet: no number to show, not even a zero. */
    pending: crowdsec.alerts === null && crowdsec.decisions === null,
    ...crowdSecFigures(crowdsec, sources, now),
    scenarios: rankedItems(crowdsec.scenarios, 4),
    note: bouncerOnly
      ? 'Une clé Bouncer ne donne que les décisions. Un compte Machine donne aussi les alertes.'
      : crowdsec.scenarios.length === 0
        ? 'Aucun scénario déclenché sur la période.'
        : null,
  }
}

export type CrowdSecBlockModel = NonNullable<ReturnType<typeof crowdSecBlock>>

// ---- Events and decisions ----

const decisionTypes: Record<string, string> = {
  ban: 'Bannissement',
  captcha: 'Captcha',
  throttle: 'Ralentissement',
  simulation: 'Simulation, sans effet',
}

export function decisionType(type: string): string {
  return decisionTypes[type] ?? type
}

export type EventRow = {
  id: string
  time: string
  severity: SeverityLook
  title: string
  detail: string
  address: string
}

export function eventRow(event: SecurityEvent, now: Date): EventRow {
  return {
    id: event.id,
    time: eventTime(event.occurredAt, now),
    severity: severityLook(event.severity),
    title: event.title,
    detail:
      event.eventCount === null
        ? event.sourceName
        : `${event.sourceName}, ${plural(event.eventCount, 'ligne de journal', 'lignes de journal')}`,
    address: event.address ?? '—',
  }
}

export type EventField = { label: string; value: string; code?: boolean }

export function eventFields(event: SecurityEvent): EventField[] {
  const scoped =
    event.scope && event.scope.toLowerCase() !== 'ip' ? ` (${event.scope.toLowerCase()})` : ''
  const fields: Array<EventField | false> = [
    { label: 'Source', value: `${event.sourceName} (CrowdSec)` },
    { label: 'Signalé le', value: formatDateTime(event.occurredAt) },
    event.startedAt !== null && { label: 'Début', value: formatDateTime(event.startedAt) },
    { label: 'Origine', value: event.address ? `${event.address}${scoped}` : '—', code: true },
    event.country !== null && { label: 'Pays', value: event.country },
    event.asName !== null && { label: 'Réseau', value: event.asName },
    event.eventCount !== null && {
      label: 'Événements',
      value: plural(event.eventCount, 'ligne de journal', 'lignes de journal'),
    },
    { label: 'Décision', value: event.action ? decisionType(event.action) : 'Aucune' },
  ]
  return fields.filter((field) => field !== false)
}

export type DecisionRow = {
  id: string
  value: string
  scope: string | null
  type: string
  scenario: string | null
  origin: string
  source: string
  remaining: string
}

export function decisionRow(decision: SecurityDecision, now: Date): DecisionRow {
  const seconds = (Date.parse(decision.expiresAt) - now.getTime()) / 1000
  return {
    id: decision.id,
    value: decision.value,
    scope: decision.scope && decision.scope.toLowerCase() !== 'ip' ? decision.scope : null,
    type: decisionType(decision.type),
    // A decision typed by hand carries a sentence, not a scenario name.
    scenario: decision.origin === 'cscli' ? null : decision.scenario,
    origin: decision.origin ?? '—',
    source: decision.sourceName,
    remaining: seconds > 0 ? shortDuration(seconds) : 'expirée',
  }
}

// ---- Form of a source ----

export const emptySourceValues: SecuritySourceValues = {
  name: '',
  access: 'machine',
  url: 'http://127.0.0.1:8080',
  machineId: 'monoops',
  secret: '',
  caCertificate: '',
  allowPlainHttp: false,
  intervalSeconds: '60',
  enabled: true,
}

export function sourceToValues(source: SecuritySource): SecuritySourceValues {
  const settings = source.settings
  return {
    ...emptySourceValues,
    name: source.name,
    access: source.access,
    url: settings?.url ?? '',
    machineId: settings?.machineId ?? '',
    caCertificate: settings?.caCertificate ?? '',
    allowPlainHttp: settings?.allowPlainHttp ?? false,
    intervalSeconds: String(settings?.intervalSeconds ?? 60),
    enabled: source.enabled,
  }
}

export function sourceInput(values: SecuritySourceValues): SecuritySourceInput {
  return {
    name: values.name.trim(),
    type: 'crowdsec',
    enabled: values.enabled,
    access: values.access,
    settings: {
      url: values.url.trim(),
      machineId: values.access === 'machine' ? values.machineId.trim() : '',
      caCertificate: values.caCertificate.trim(),
      allowPlainHttp: values.allowPlainHttp,
      intervalSeconds: Number(values.intervalSeconds),
    },
    ...(values.secret ? { secret: values.secret } : {}),
  }
}

/**
 * Whether the stored secret still serves: never after a change of address,
 * access, login or authority (the server refuses it too).
 */
export function keepsSecret(source: SecuritySource, values: SecuritySourceValues): boolean {
  const before = source.settings
  const after = sourceInput(values)
  return (
    before !== null &&
    source.access === after.access &&
    before.url === after.settings.url.replace(/\/+$/, '') &&
    before.machineId === after.settings.machineId &&
    before.caCertificate === after.settings.caCertificate
  )
}

// ---- Test of a source ----

export type TestStepRow = {
  name: string
  status: SourceTestStep['status']
  detail: string
}

const stepNames: Record<SourceTestStep['name'], string> = {
  address: 'Adresse',
  certificate: 'Certificat',
  authentication: 'Authentification',
  read: 'Lecture',
}

function stepDetail(step: SourceTestStep, test: SourceTest, access: CrowdSecAccess): string {
  if (step.error) {
    const problem = sourceProblem(step.error.code, step.error.status)
    return `${problem.title}. ${problem.remedy}`
  }
  const failedBefore = test.steps
    .slice(0, test.steps.indexOf(step))
    .some((previous) => previous.status === 'failed')
  if (step.status === 'skipped')
    return step.name === 'certificate' && !failedBefore
      ? 'Sans objet : connexion HTTP.'
      : 'Non vérifiée.'
  switch (step.name) {
    case 'address':
      return 'CrowdSec répond.'
    case 'certificate':
      return 'Valide pour cette adresse.'
    case 'authentication':
      return access === 'machine' ? 'Compte Machine accepté.' : 'Clé Bouncer acceptée.'
    case 'read': {
      const decisions = plural(test.decisions ?? 0, 'décision active', 'décisions actives')
      return access === 'machine'
        ? `${plural(test.alerts ?? 0, 'alerte lue', 'alertes lues')} et ${decisions}.`
        : `${decisions}. Alertes non accessibles avec une clé Bouncer.`
    }
  }
}

export function testSteps(test: SourceTest, access: CrowdSecAccess): TestStepRow[] {
  return test.steps.map((step) => ({
    name: stepNames[step.name],
    status: step.status,
    detail: stepDetail(step, test, access),
  }))
}

/** "réussi", or the step that failed: "étape 3 sur 4". */
export function testVerdict(test: SourceTest): string {
  if (test.ok) return 'réussi'
  const failed = test.steps.findIndex((step) => step.status === 'failed')
  return failed < 0 ? 'incomplet' : `échec à l’étape ${failed + 1} sur ${test.steps.length}`
}

/** What to run in CrowdSec before adding the source. */
export function preparation(access: CrowdSecAccess): {
  title: string
  text: string
  command: string
  note: string
} {
  return access === 'machine'
    ? {
        title: 'Créer le compte dans CrowdSec',
        text: 'Sur la machine qui héberge la LAPI. La commande affiche l’identifiant et le mot de passe, sans toucher aux fichiers de CrowdSec :',
        command: 'sudo cscli machines add monoops --auto -f -',
        note: 'CrowdSec n’a pas de compte limité à la lecture : ce compte pourrait lever une décision. MonoOps ne le fait jamais.',
      }
    : {
        title: 'Créer la clé dans CrowdSec',
        text: 'Sur la machine qui héberge la LAPI :',
        command: 'sudo cscli bouncers add monoops',
        note: 'Une clé Bouncer ne donne accès qu’aux décisions, pas aux alertes.',
      }
}
