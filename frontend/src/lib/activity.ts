import type { Alert } from './api/alerts'
import type { MonitorEvent } from './api/monitoring'
import { alertLink, alertValueText, describeTarget, severityLabel, severityTone } from './alerts'
import { containerStateLabel } from './containers'
import { eventSeverityLabel, eventTarget, eventTone, eventTypeLabel } from './events'
import type { BadgeTone } from '../components/ui/Badge'

export type ActivityFilter = 'all' | 'alert' | 'event'

export type ActivityEntry = {
  key: string
  kind: 'alert' | 'event'
  title: string
  severity: string
  tone: BadgeTone
  /** An open alert: listed first, with a filled mark. */
  open: boolean
  detail: string
  at: string
  to: string
}

/**
 * Alerts of one rule fired in the same minute come from one incident (thirty
 * full volumes, for instance): they share a line, so that they do not push
 * everything else out of the list.
 */
function groupAlerts(alerts: Alert[]): Alert[][] {
  const groups = new Map<string, Alert[]>()
  for (const alert of alerts) {
    const key = `${alert.ruleId}|${alert.state === 'resolved'}|${alert.firedAt.slice(0, 16)}`
    groups.set(key, [...(groups.get(key) ?? []), alert])
  }
  return Array.from(groups.values())
}

function alertEntry(group: Alert[]): ActivityEntry {
  const first = group[0]
  const open = first.state !== 'resolved'
  const state = !open
    ? ', résolue'
    : first.silenced
      ? ', en silence'
      : first.state === 'acknowledged'
        ? ', acquittée'
        : ''
  return {
    key: `alert-${first.id}`,
    kind: 'alert',
    title: first.ruleName,
    severity: `${severityLabel(first.severity)}${state}`,
    tone: open ? severityTone(first.severity) : 'neutral',
    open,
    detail:
      group.length > 1
        ? `${group.length} cibles, dont ${describeTarget(first)}`
        : `${describeTarget(first)}, ${alertValueText(first)}`,
    at: first.resolvedAt ?? first.firedAt,
    to: group.length > 1 ? '/alerts' : (alertLink(first)?.to ?? '/alerts'),
  }
}

function eventDetail(event: MonitorEvent, containerNames: Map<string, string>): string {
  const target = eventTarget(event)
  const name =
    target?.kind === 'unit'
      ? target.label
      : event.containerId
        ? containerNames.get(event.containerId)
        : undefined
  const { previousState, state } = event.metadata ?? {}
  const change =
    typeof previousState === 'string' && typeof state === 'string' && previousState !== state
      ? `${containerStateLabel(previousState)} → ${containerStateLabel(state)}`
      : null
  // The API message is a technical sentence: shown only when nothing better.
  return [name, change].filter(Boolean).join(', ') || event.message
}

function eventEntry(event: MonitorEvent, containerNames: Map<string, string>): ActivityEntry {
  return {
    key: `event-${event.id}`,
    kind: 'event',
    title: eventTypeLabel(event.type),
    severity: eventSeverityLabel(event.severity),
    tone: eventTone(event.severity),
    open: false,
    detail: eventDetail(event, containerNames),
    at: event.occurredAt,
    to: eventTarget(event)?.to ?? '/events',
  }
}

/** Alerts and events in one list: open alerts first, then the most recent. */
export function mergeActivity(
  input: { alerts: Alert[]; events: MonitorEvent[]; containerNames: Map<string, string> },
  filter: ActivityFilter,
  limit: number,
): ActivityEntry[] {
  return [
    ...groupAlerts(input.alerts).map(alertEntry),
    ...input.events.map((event) => eventEntry(event, input.containerNames)),
  ]
    .filter((entry) => filter === 'all' || entry.kind === filter)
    .sort(
      (left, right) =>
        Number(right.open) - Number(left.open) || Date.parse(right.at) - Date.parse(left.at),
    )
    .slice(0, limit)
}
