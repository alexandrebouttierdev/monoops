import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { loadState } from '../../hooks/loadState'
import { useNow } from '../../hooks/useNow'
import { securityModuleQueryKey } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import {
  getCrowdSecOverview,
  listSecurityDecisions,
  listSecurityEvents,
  type SecurityWindowName,
} from '../../lib/api/securityModule'
import { useRefreshInterval } from '../../lib/refresh'
import { canManageSecurity } from '../../lib/roles'
import {
  barSeries,
  barTicks,
  barUnit,
  crowdSecDetailFigures,
  decisionRow,
  decisionsHeadline,
  eventRow,
  eventsPath,
  plural,
  rankedItems,
  securityWindows,
  sourceState,
  toolState,
} from '../../lib/securityModule'

const latestAlerts = 5

/** Logic and view model of CrowdSecPage. */
export function useCrowdSecPage() {
  const refreshInterval = useRefreshInterval() || false
  const { user } = useSession()
  const now = new Date(useNow(5_000))
  const [window, setWindow] = useState<SecurityWindowName>('24h')
  const overviewQuery = useQuery({
    queryKey: [...securityModuleQueryKey, 'crowdsec', window],
    queryFn: () => getCrowdSecOverview(window),
    placeholderData: keepPreviousData,
    refetchInterval: refreshInterval,
  })
  const decisionsQuery = useInfiniteQuery({
    queryKey: [...securityModuleQueryKey, 'decisions'],
    queryFn: ({ pageParam }) => listSecurityDecisions(pageParam ?? undefined),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor,
    refetchInterval: refreshInterval,
  })
  const latestQuery = useQuery({
    queryKey: [...securityModuleQueryKey, 'events', 'latest', 'crowdsec'],
    queryFn: () => listSecurityEvents({ sourceType: 'crowdsec', limit: latestAlerts }),
    refetchInterval: refreshInterval,
  })

  const overview = overviewQuery.data
  const summary = overview?.summary
  const decisions = (decisionsQuery.data?.pages ?? []).flatMap((page) =>
    page.decisions.map((decision) => decisionRow(decision, now)),
  )

  return {
    state: loadState(overviewQuery),
    canManage: canManageSecurity(user?.role),
    window,
    setWindow,
    windows: securityWindows,
    view: overview && {
      empty: overview.sources.length === 0,
      headline: decisionsHeadline(summary ?? null),
      tool: toolState(overview.sources, now),
      failures: overview.sources
        .filter((source) => source.status === 'error')
        .map((source) => ({
          id: source.id,
          name: source.name,
          state: sourceState(source, now).detail,
        })),
      figures: summary ? crowdSecDetailFigures(summary, overview.sources, window, now) : null,
      truncated: summary?.decisions?.truncated ?? false,
      chart:
        overview.timelines.length > 0
          ? {
              title: `Alertes ${barUnit(overview.window.name)}`,
              series: barSeries(overview.timelines, overview.sources, overview.window),
              ticks: barTicks(overview.window, 8),
            }
          : null,
      /** Null when the alerts are not readable: a bouncer key, or no reading yet. */
      alerts: summary?.alerts ? plural(summary.alerts.total, 'alerte') : null,
      scenarios: rankedItems(summary?.scenarios ?? [], 10),
      severalSources: overview.sources.length > 1,
    },
    decisions: {
      state: loadState(decisionsQuery),
      rows: decisions,
      hasMore: decisionsQuery.hasNextPage,
      loadingMore: decisionsQuery.isFetchingNextPage,
      loadMore: () => void decisionsQuery.fetchNextPage(),
    },
    latest: {
      state: loadState(latestQuery),
      to: eventsPath({ tool: 'crowdsec' }),
      rows: (latestQuery.data?.events ?? []).map((event) => eventRow(event, now)),
    },
  }
}

export type CrowdSecPageModel = ReturnType<typeof useCrowdSecPage>
