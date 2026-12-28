import type {
  RankedItem,
  RankedSignature,
  SecurityBar,
  SecurityRecordKind,
  SecuritySeverity,
  SecuritySource,
  SecurityWindow,
  SourceIntake,
  SuricataOverview,
  SuricataSummary,
} from './api/securityModule'
import { formatCount, formatPercent } from './format'
import {
  awaitsFirstMessage,
  eventsPath,
  eventTime,
  plural,
  rankedItems,
  recordNames,
  severityLook,
  shortDuration,
  silentSince,
  sourceKind,
  toolState,
  windowLabel,
  type BarLevel,
  type Headline,
  type SeverityLook,
  type SourceState,
} from './securityModule'

const secondsBetween = (value: string, now: Date) => (now.getTime() - Date.parse(value)) / 1000

/** The last thing received, when every source that answers has gone silent. */
function lastBeforeSilence(sources: SecuritySource[], now: Date): string | null {
  const enabled = sources.filter((source) => source.enabled)
  const silent = enabled.map((source) => silentSince(source, now))
  return enabled.length > 0 && silent.every((value) => value !== null)
    ? (silent.sort().at(-1) ?? null)
    : null
}

/** State of the Suricata sources: how old the last alert is, or what is wrong. */
export function suricataState(
  sources: SecuritySource[],
  lastAlertAt: string | null,
  now: Date,
): SourceState {
  const state = toolState(sources, now)
  if (state.tone !== 'success') return state
  const enabled = sources.filter((source) => source.enabled)
  if (enabled.every(awaitsFirstMessage))
    return { tone: 'neutral', label: 'En attente du premier message', detail: '' }
  const silent = lastBeforeSilence(sources, now)
  if (silent)
    return {
      tone: 'warning',
      label: `Rien reçu depuis ${shortDuration(secondsBetween(silent, now))}`,
      detail: '',
    }
  return lastAlertAt
    ? {
        tone: 'success',
        label: `Dernière alerte il y a ${shortDuration(secondsBetween(lastAlertAt, now))}`,
        detail: '',
      }
    : { tone: 'success', label: 'À jour, aucune alerte', detail: '' }
}

export type SeverityCount = {
  severity: SecuritySeverity
  look: SeverityLook
  value: string
}

export type SeveritySplit = {
  counts: SeverityCount[]
  /** Proportions of the bar, by weight; empty without any alert. */
  parts: Array<{ level: BarLevel; count: number }>
  /** The bar in words. */
  summary: string
}

/** The five severities, and "none" only when Suricata left it out. */
export function severitySplit(counts: SecurityBar): SeveritySplit {
  const shown = (['critical', 'high', 'medium', 'low', 'info', 'none'] as const).filter(
    (severity) => severity !== 'none' || counts.none > 0,
  )
  const parts = [
    { level: 'severe' as const, count: counts.critical + counts.high },
    { level: 'medium' as const, count: counts.medium },
    { level: 'other' as const, count: counts.low + counts.info + counts.none },
  ]
  return {
    counts: shown.map((severity) => ({
      severity,
      look: severityLook(severity),
      value: formatCount(counts[severity]),
    })),
    parts: parts.filter((part) => part.count > 0),
    summary: shown
      .map((severity) => `${severityLook(severity).label} ${formatCount(counts[severity])}`)
      .join(', '),
  }
}

export type SignatureRow = {
  name: string
  category: string
  look: SeverityLook
  last: string
  value: string
  share: number
  to: string
}

export function signatureRows(
  signatures: RankedSignature[],
  window: SecurityWindow,
  now: Date,
): SignatureRow[] {
  const max = Math.max(1, ...signatures.map((signature) => signature.count))
  return signatures.map((signature) => ({
    name: signature.name,
    category: signature.category ?? 'Sans catégorie',
    look: severityLook(signature.severity),
    last: eventTime(signature.lastAt, now),
    value: formatCount(signature.count),
    share: signature.count / max,
    to: eventsPath({ search: signature.name, tool: 'suricata', period: window.name }),
  }))
}

/** Rankings side by side stay short; the list of events holds the rest. */
const rankedShown = 6

/** A ranking of the alerts, each name leading to its events. */
function ranking(items: RankedItem[], unnamed: string, window: SecurityWindow) {
  return rankedItems(items, rankedShown).map((item) => ({
    ...item,
    name: item.name || unnamed,
    ...(item.name && {
      to: eventsPath({ search: item.name, tool: 'suricata', period: window.name }),
    }),
  }))
}

/** "5 premières sur 23", nothing when the list is whole. */
function firstOf(shown: number, total: number): string | null {
  return total > shown ? `${shown} premières sur ${formatCount(total)}` : null
}

/** Why there is no number to show, which is not zero. */
function unknownAlerts(sources: SecuritySource[]): Headline {
  const enabled = sources.filter((source) => source.enabled)
  if (enabled.length === 0)
    return {
      title: 'Suricata n’est plus lu',
      text: 'Toutes ses sources sont désactivées, et rien n’a été reçu avant.',
    }
  if (enabled.some(awaitsFirstMessage))
    return {
      title: 'En attente du premier message',
      text: 'Le port est ouvert et rien n’est encore arrivé. Ce n’est pas la même chose que zéro alerte.',
    }
  if (enabled.some((source) => source.status === 'pending'))
    return {
      title: 'Première lecture en cours',
      text: 'Les premiers nombres arrivent dans quelques secondes.',
    }
  return {
    title: 'Suricata n’a pas pu être lu',
    text: 'MonoOps ne sait pas encore ce qu’il a signalé.',
  }
}

const silenceNote =
  'Le réseau est peut-être calme, ou plus rien n’est envoyé : MonoOps ne peut pas le savoir.'

/** View model of the Suricata block of the overview and of the dashboard. */
export function suricataBlock(
  overview: {
    window: SecurityWindow
    sources: SecuritySource[]
    suricata: SuricataSummary | null
  },
  now: Date,
) {
  const { suricata, window } = overview
  if (!suricata) return null
  const sources = overview.sources.filter((source) => source.type === 'suricata')
  const { alerts } = suricata
  const state = suricataState(sources, suricata.lastAlertAt, now)
  const silent = lastBeforeSilence(sources, now)
  return {
    state,
    /** Nothing was received yet: no number to show, not even a zero. */
    unknown: alerts ? null : unknownAlerts(sources),
    /** A true zero: Suricata was read and reported nothing. */
    quiet: alerts?.total === 0 ? `Aucune alerte sur ${windowLabel(window.name)}` : null,
    split: alerts && alerts.total > 0 ? severitySplit(alerts.severities) : null,
    /** The numbers stop before now. */
    stale: state.tone === 'danger' || silent !== null,
    signatures: signatureRows(suricata.signatures.slice(0, 4), window, now),
    note: silent ? silenceNote : null,
  }
}

export type SuricataBlockModel = NonNullable<ReturnType<typeof suricataBlock>>

function headline(overview: SuricataOverview): Headline {
  const alerts = overview.summary?.alerts
  if (!alerts) return unknownAlerts(overview.sources)
  const during = `sur ${windowLabel(overview.window.name)}`
  const { critical, high } = alerts.severities
  const limits = 'Suricata signale un trafic ; il ne le bloque que s’il est configuré pour cela.'
  if (critical + high === 0)
    return {
      title: `${alerts.total > 0 ? plural(alerts.total, 'alerte') : 'Aucune alerte'} ${during}`,
      text: `${alerts.total > 0 ? 'Aucune n’est critique ni élevée.' : 'Suricata a été lu et n’a rien signalé.'} ${limits}`,
    }
  return {
    title:
      critical > 0 && high > 0
        ? `${plural(critical, 'alerte critique', 'alertes critiques')} et ${plural(high, 'élevée')}`
        : critical > 0
          ? plural(critical, 'alerte critique', 'alertes critiques')
          : plural(high, 'alerte élevée', 'alertes élevées'),
    text: `${plural(alerts.total, 'alerte')} ${during}. ${limits}`,
  }
}

/** What a source received on the period, whatever was kept of it. */
function intakeRow(source: SecuritySource, intake: SourceIntake | undefined) {
  const counts = intake ?? { received: 0, unreadable: 0, dropped: 0, refused: 0 }
  const [read, dropped] =
    source.access === 'syslog'
      ? [
          plural(counts.received, 'message lu', 'messages lus'),
          plural(counts.dropped, 'non conservé', 'non conservés'),
        ]
      : [
          plural(counts.received, 'ligne lue', 'lignes lues'),
          plural(counts.dropped, 'non conservée', 'non conservées'),
        ]
  const { sensor } = source
  return {
    id: source.id,
    name: source.name,
    kind: sourceKind(source),
    counts: `${read}, ${plural(counts.unreadable, 'illisible')}, ${dropped}.`,
    refused:
      counts.refused > 0
        ? `${plural(counts.refused, 'envoi refusé', 'envois refusés')} : expéditeur non autorisé, ou connexion TLS échouée.`
        : null,
    sensor: sensor
      ? `Suricata, démarré depuis ${shortDuration(sensor.uptimeSeconds)} : ${plural(sensor.packets, 'paquet vu', 'paquets vus')}, ${plural(sensor.dropped, 'perdu')}.`
      : null,
  }
}

/** A sensor that loses packets does not see everything. */
function blindSensors(sources: SecuritySource[]) {
  return sources.flatMap(({ id, name, enabled, sensor }) =>
    enabled && sensor && sensor.packets > 0 && sensor.dropped / sensor.packets >= 0.01
      ? [{ id, name, share: formatPercent((100 * sensor.dropped) / sensor.packets) }]
      : [],
  )
}

/** View model of the Suricata page, without its chart. */
export function suricataDetail(overview: SuricataOverview, now: Date) {
  const { sources, summary, window } = overview
  const alerts = summary?.alerts ?? null
  const signatures = signatureRows(summary?.signatures ?? [], window, now)
  const categories = ranking(summary?.categories ?? [], 'Sans catégorie', window)
  const addresses = ranking(summary?.addresses ?? [], 'Adresse absente', window)
  const protocols = rankedItems(summary?.protocols ?? [], rankedShown).map((item) => ({
    ...item,
    name: item.name || 'Protocole absent',
  }))
  return {
    empty: sources.length === 0,
    during: `sur ${windowLabel(window.name)}`,
    headline: headline(overview),
    tool: suricataState(sources, summary?.lastAlertAt ?? null, now),
    silence: lastBeforeSilence(sources, now) ? silenceNote : null,
    blindSensors: blindSensors(sources),
    split: alerts && severitySplit(alerts.severities),
    signatures,
    signaturesShown: firstOf(signatures.length, alerts?.signatures ?? 0),
    categories,
    categoriesShown: firstOf(categories.length, alerts?.categories ?? 0),
    addresses,
    addressesShown: firstOf(addresses.length, alerts?.addresses ?? 0),
    protocols,
    protocolsShown: firstOf(protocols.length, alerts?.protocols ?? 0),
    intake: sources.map((source) =>
      intakeRow(
        source,
        overview.intake.find((item) => item.sourceId === source.id),
      ),
    ),
    records: (Object.keys(recordNames) as SecurityRecordKind[])
      .filter((kind) => (overview.records[kind] ?? 0) > 0)
      .map((kind) => ({
        kind,
        label: recordNames[kind].many,
        value: formatCount(overview.records[kind]),
        to: eventsPath({ kind, tool: 'suricata', period: window.name }),
      })),
  }
}
