import { useState } from 'react'
import { loadState } from '../../hooks/loadState'
import { useNow } from '../../hooks/useNow'
import { useSession } from '../../hooks/useSession'
import type { SecurityWindowName } from '../../lib/api/securityModule'
import { canManageSecurity } from '../../lib/roles'
import {
  barSeries,
  barTicks,
  barUnit,
  crowdSecBlock,
  eventRow,
  overviewHeadline,
  securityWindows,
  sourceKind,
  sourceProblem,
  sourceState,
} from '../../lib/securityModule'
import { useSecurityOverview } from './useSecurityOverview'

/** Logic and view model of SecurityPage. */
export function useSecurityPage() {
  const [window, setWindow] = useState<SecurityWindowName>('24h')
  const query = useSecurityOverview(window)
  const { user } = useSession()
  const now = new Date(useNow(5_000))
  const overview = query.data

  return {
    state: loadState(query),
    canManage: canManageSecurity(user?.role),
    window,
    setWindow,
    windows: securityWindows,
    view: overview && {
      /** Nothing is configured: the page explains instead of showing zeros. */
      empty: overview.sources.length === 0,
      headline: overviewHeadline(overview),
      failures: overview.sources
        .filter((source) => source.status === 'error')
        .map((source) => ({
          id: source.id,
          name: source.name,
          state: sourceState(source, now).detail,
          problem: sourceProblem(source.lastError, source.lastErrorStatus).title,
        })),
      /** Absent while no alert was ever read: empty bars would mean zero. */
      chart: overview.timelines.length > 0 && {
        title: `Événements ${barUnit(overview.window.name)}`,
        series: barSeries(overview.timelines, overview.sources, overview.window),
        ticks: barTicks(overview.window, 8),
        withSeverities: overview.timelines.some((timeline) =>
          timeline.bars.some((bar) => bar.critical + bar.high + bar.medium > 0),
        ),
      },
      latest: overview.latestEvents.map((event) => eventRow(event, now)),
      sources: overview.sources.map((source) => ({
        id: source.id,
        name: source.name,
        kind: sourceKind(source),
        state: sourceState(source, now),
      })),
      crowdSec: crowdSecBlock(overview, now),
    },
  }
}
