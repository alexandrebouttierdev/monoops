import { useState } from 'react'
import { loadState } from '../../hooks/loadState'
import { useNow } from '../../hooks/useNow'
import { useSession } from '../../hooks/useSession'
import type { SecurityWindowName } from '../../lib/api/securityModule'
import { formatCount } from '../../lib/format'
import { canManageSecurity } from '../../lib/roles'
import {
  barSeries,
  barTicks,
  barUnit,
  crowdSecBlock,
  eventRow,
  eventsPath,
  eventTotals,
  overviewHeadline,
  plural,
  securityWindows,
  withSeverities,
  sourceKind,
  sourceProblem,
  sourceState,
} from '../../lib/securityModule'
import { suricataBlock } from '../../lib/suricata'
import { useSecurityOverview } from './useSecurityOverview'

/** Logic and view model of SecurityPage. */
export function useSecurityPage() {
  const [window, setWindow] = useState<SecurityWindowName>('24h')
  const query = useSecurityOverview(window)
  const { user } = useSession()
  const now = new Date(useNow(5_000))
  const overview = query.data
  const serious = overview?.seriousEvents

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
        title: plural(eventTotals(overview.timelines)?.total ?? 0, 'événement'),
        context: `${barUnit(overview.window.name)}${overview.timelines.length > 1 ? ', une échelle par source' : ''}`,
        series: barSeries(overview.timelines, overview.sources, overview.window),
        ticks: barTicks(overview.window, 8),
        withSeverities: withSeverities(overview.timelines),
        /** Two tools can report the same incident: the total is not one of attacks. */
        severalTools: overview.crowdsec !== null && overview.suricata !== null,
      },
      latest: overview.latestEvents.map((event) => eventRow(event, now)),
      /** The critical and high events come first, when there are any. */
      serious: serious &&
        serious.count > 0 && {
          rows: serious.events.map((event) => eventRow(event, now)),
          link:
            serious.count > serious.events.length
              ? `Voir les ${formatCount(serious.count)}`
              : 'Voir dans la liste',
          to: eventsPath({ severity: 'severe', period: overview.window.name }),
        },
      sources: overview.sources.map((source) => ({
        id: source.id,
        name: source.name,
        kind: sourceKind(source),
        state: sourceState(source, now),
      })),
      crowdSec: crowdSecBlock(overview, now),
      suricata: suricataBlock(overview, now),
    },
  }
}
