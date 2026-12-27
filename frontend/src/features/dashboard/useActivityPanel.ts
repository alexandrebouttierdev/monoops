import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useOpenAlerts } from '../../hooks/useOpenAlerts'
import { mergeActivity, type ActivityFilter } from '../../lib/activity'
import { listAlerts } from '../../lib/api/alerts'
import { listContainers, listEvents } from '../../lib/api/monitoring'
import { formatDateTime, formatRelativeTime } from '../../lib/format'
import { useRefreshInterval } from '../../lib/refresh'
import { alertsQueryKey } from '../alerts/queryKeys'
import { useContainersQuery } from './queries'

const shownEntries = 8
/** Read a little more than shown: a filter must not empty the list. */
const readEntries = 30
const day = 24 * 60 * 60 * 1000

/** Alerts resolved over the same 24 hours as the events. */
async function listRecentlyResolved() {
  const since = Date.now() - day
  const alerts = await listAlerts('resolved', readEntries)
  return alerts.filter((alert) => Date.parse(alert.resolvedAt ?? alert.firedAt) >= since)
}

export const activityFilters: ReadonlyArray<{ value: ActivityFilter; label: string }> = [
  { value: 'all', label: 'Tout' },
  { value: 'alert', label: 'Alertes' },
  { value: 'event', label: 'Événements' },
]

/** View model of what happened: open alerts, then alerts and events by date. */
export function useActivityPanel() {
  const refreshInterval = useRefreshInterval()
  const [filter, setFilter] = useState<ActivityFilter>('all')
  const open = useOpenAlerts()
  const resolved = useQuery({
    queryKey: [...alertsQueryKey, 'resolved', 'recent'],
    queryFn: listRecentlyResolved,
    refetchInterval: refreshInterval || false,
  })
  const events = useQuery({
    queryKey: ['events', 'dashboard'],
    queryFn: () => listEvents({ limit: readEntries }),
    refetchInterval: refreshInterval || false,
  })
  const containers = useContainersQuery()
  const present = new Set((containers.data ?? []).map((container) => container.id))
  // An event may be about a container that is gone: its name is then only in
  // the complete inventory, read when there is such an event.
  const everyContainer = useQuery({
    queryKey: ['containers', true],
    queryFn: () => listContainers(true),
    enabled:
      containers.data !== undefined &&
      (events.data ?? []).some((event) => event.containerId && !present.has(event.containerId)),
  })

  const entries = mergeActivity(
    {
      alerts: [...open.alerts, ...(resolved.data ?? [])],
      events: events.data ?? [],
      containerNames: new Map(
        [...(everyContainer.data ?? []), ...(containers.data ?? [])].map((container) => [
          container.id,
          container.name,
        ]),
      ),
    },
    filter,
    shownEntries,
  )
  const alertsError = open.error ?? resolved.error

  return {
    filter,
    setFilter,
    entries: entries.map((entry) => ({
      ...entry,
      age: formatRelativeTime(entry.at),
      date: formatDateTime(entry.at),
    })),
    isLoading: open.isLoading || resolved.isLoading || events.isLoading,
    /** Each source fails alone: the other one stays listed. */
    errors: [
      alertsError && { key: 'alerts', message: `Alertes illisibles : ${alertsError.message}` },
      events.error && { key: 'events', message: `Événements illisibles : ${events.error.message}` },
    ].filter((error) => error !== null),
    empty: {
      all: 'Aucune alerte ni aucun événement sur les dernières 24 heures.',
      alert: 'Aucune alerte ouverte, ni résolue sur les dernières 24 heures.',
      event: 'Aucun événement sur les dernières 24 heures.',
    }[filter],
    more:
      filter === 'alert'
        ? { to: '/alerts', label: 'Toutes les alertes' }
        : { to: '/events', label: 'Tous les événements' },
  }
}
