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
  type SecurityEventKind,
  type SecuritySourceType,
  type SecurityWindowName,
} from '../../lib/api/securityModule'
import { useRefreshInterval } from '../../lib/refresh'
import { canManageSecurity } from '../../lib/roles'
import {
  eventFields,
  eventLook,
  eventNote,
  eventRow,
  filterSeverities,
  keptRecords,
  plural,
  rawNote,
  recordNames,
  severityFilters,
  toolNames,
  windowStart,
  type SeverityFilter,
} from '../../lib/securityModule'

const pageSize = 50

export const eventWindows: ReadonlyArray<{ value: SecurityWindowName; label: string }> = [
  { value: '24h', label: '24 heures' },
  { value: '7d', label: '7 jours' },
  { value: '30d', label: '30 jours' },
]

const toolFilters: ReadonlyArray<{ value: SecuritySourceType | ''; label: string }> = [
  { value: '', label: 'Toutes' },
  { value: 'crowdsec', label: toolNames.crowdsec },
  { value: 'suricata', label: toolNames.suricata },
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
  const tool = toolFilters.find((filter) => filter.value === params.get('tool'))?.value ?? ''
  const records = keptRecords(sources.sources)
  const typed = params.get('kind') ?? ''
  const kind: SecurityEventKind = typed in recordNames ? (typed as SecurityEventKind) : 'alert'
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
    queryKey: [...securityModuleQueryKey, 'events', window, severity, tool, kind, settledSearch],
    queryFn: ({ pageParam }) =>
      listSecurityEvents({
        kinds: [kind],
        ...(tool && { sourceType: tool }),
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
    tool,
    setTool: (value: string) => change({ tool: value }, true),
    /** Nothing to choose with a single tool. */
    tools: sources.tools.crowdsec && sources.tools.suricata ? toolFilters : null,
    kind,
    setKind: (value: string) => change({ kind: value === 'alert' ? '' : value }, true),
    /** Only once a source keeps records of the traffic, which are not alerts. */
    kinds:
      records.length > 0 || kind !== 'alert'
        ? [
            { value: 'alert', label: 'Alertes' },
            ...(Object.keys(recordNames) as Array<keyof typeof recordNames>)
              .filter((record) => records.includes(record) || record === kind)
              .map((record) => ({ value: record, label: recordNames[record].many })),
          ]
        : null,
    filtered: search !== '' || severity !== 'all' || tool !== '' || kind !== 'alert',
    clearFilters: () => change({ q: '', severity: '', tool: '', kind: '' }, true),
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
              severity: eventLook(event),
              fields: eventFields(event),
              message: event.message,
              note: eventNote(event),
              rawNote: rawNote(event.sourceType),
              raw: event.raw === null ? null : JSON.stringify(event.raw, null, 2),
              sameAddress: address
                ? () => change({ q: address, severity: '', tool: '', event: '' }, false)
                : null,
            },
          },
  }
}

export type SecurityEventsPageModel = ReturnType<typeof useSecurityEventsPage>
