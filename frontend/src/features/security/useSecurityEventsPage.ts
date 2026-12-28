import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { loadState } from '../../hooks/loadState'
import { useDebounced } from '../../hooks/useDebounced'
import { useNow } from '../../hooks/useNow'
import { securityModuleQueryKey, useSecuritySources } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import {
  getSecurityEvent,
  listSecurityEvents,
  type SecurityWindowName,
} from '../../lib/api/securityModule'
import { useRefreshInterval } from '../../lib/refresh'
import { canManageSecurity } from '../../lib/roles'
import {
  eventFields,
  eventRow,
  filterSeverities,
  plural,
  severityFilters,
  severityLook,
  windowStart,
  type SeverityFilter,
} from '../../lib/securityModule'

const pageSize = 50

export const eventWindows: ReadonlyArray<{ value: SecurityWindowName; label: string }> = [
  { value: '24h', label: '24 heures' },
  { value: '7d', label: '7 jours' },
  { value: '30d', label: '30 jours' },
]

/**
 * Logic and view model of SecurityEventsPage. The filters and the open event
 * are in the address: a link leads to them and "back" closes the detail.
 */
export function useSecurityEventsPage() {
  const refreshInterval = useRefreshInterval()
  const { user } = useSession()
  const sources = useSecuritySources()
  const now = new Date(useNow(30_000))
  const [params, setParams] = useSearchParams()
  const search = params.get('q') ?? ''
  const settledSearch = useDebounced(search.trim())
  const severity: SeverityFilter =
    severityFilters.find((filter) => filter.value === params.get('severity'))?.value ?? 'all'
  const window: SecurityWindowName =
    eventWindows.find((option) => option.value === params.get('period'))?.value ?? '7d'
  const selected = params.get('event')

  const change = (values: Record<string, string>, replace: boolean) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        for (const [name, value] of Object.entries(values)) {
          if (value) next.set(name, value)
          else next.delete(name)
        }
        return next
      },
      { replace },
    )

  const events = useInfiniteQuery({
    queryKey: [...securityModuleQueryKey, 'events', window, severity, settledSearch],
    queryFn: ({ pageParam }) =>
      listSecurityEvents({
        severities: filterSeverities(severity),
        search: settledSearch,
        from: windowStart(window, new Date()),
        cursor: pageParam ?? undefined,
        limit: pageSize,
      }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor,
    refetchInterval: refreshInterval || false,
  })
  const detail = useQuery({
    queryKey: [...securityModuleQueryKey, 'event', selected],
    queryFn: () => getSecurityEvent(selected ?? ''),
    enabled: selected !== null,
    // An event never changes once read.
    staleTime: Infinity,
  })

  const rows = (events.data?.pages ?? []).flatMap((page) =>
    page.events.map((event) => eventRow(event, now)),
  )
  const event = detail.data
  const address = event?.address

  return {
    state: loadState(events),
    /** Null until the sources were read: no source is not "no event". */
    hasSource: sources.data ? sources.sources.length > 0 : null,
    canManage: canManageSecurity(user?.role),
    retention: sources.data ? plural(sources.data.retentionDays, 'jour') : null,
    search,
    setSearch: (value: string) => change({ q: value }, true),
    severity,
    setSeverity: (value: string) => change({ severity: value === 'all' ? '' : value }, true),
    severities: severityFilters,
    window,
    setWindow: (value: string) => change({ period: value }, true),
    windows: eventWindows,
    filtered: search !== '' || severity !== 'all',
    clearFilters: () => change({ q: '', severity: '' }, true),
    rows: rows.map((row) => ({ ...row, selected: row.id === selected })),
    count: `${plural(rows.length, 'événement affiché', 'événements affichés')}`,
    hasMore: events.hasNextPage,
    loadingMore: events.isFetchingNextPage,
    loadMore: () => void events.fetchNextPage(),
    open: (id: string) => change({ event: id }, false),
    detail:
      selected === null
        ? null
        : {
            state: loadState(detail),
            close: () => change({ event: '' }, true),
            event: event && {
              title: event.title,
              severity: severityLook(event.severity),
              fields: eventFields(event),
              message: event.message,
              note:
                event.action === 'simulation'
                  ? 'Scénario en simulation : CrowdSec l’a signalé sans prendre de mesure.'
                  : event.action
                    ? 'La décision vient de CrowdSec. MonoOps ne peut ni la lever ni la prolonger.'
                    : 'CrowdSec a signalé cette activité sans prendre de décision.',
              raw: event.raw === null ? null : JSON.stringify(event.raw, null, 2),
              sameAddress: address
                ? () => change({ q: address, severity: '', event: '' }, false)
                : null,
            },
          },
  }
}

export type SecurityEventsPageModel = ReturnType<typeof useSecurityEventsPage>
