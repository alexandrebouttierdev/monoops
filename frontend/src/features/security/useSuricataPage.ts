import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { loadState } from '../../hooks/loadState'
import { useNow } from '../../hooks/useNow'
import { securityModuleQueryKey } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import { getSuricataOverview, type SecurityWindowName } from '../../lib/api/securityModule'
import { useRefreshInterval } from '../../lib/refresh'
import { canManageSecurity } from '../../lib/roles'
import {
  barSeries,
  barTicks,
  barUnit,
  eventRow,
  eventsPath,
  securityWindows,
  sourceProblem,
  sourceState,
} from '../../lib/securityModule'
import { suricataDetail } from '../../lib/suricata'

/** Logic and view model of SuricataPage. */
export function useSuricataPage() {
  const refreshInterval = useRefreshInterval()
  const { user } = useSession()
  const now = new Date(useNow(5_000))
  const [window, setWindow] = useState<SecurityWindowName>('24h')
  const query = useQuery({
    queryKey: [...securityModuleQueryKey, 'suricata', window],
    queryFn: () => getSuricataOverview(window),
    placeholderData: keepPreviousData,
    refetchInterval: refreshInterval || false,
  })
  const overview = query.data
  return {
    state: loadState(query),
    canManage: canManageSecurity(user?.role),
    window,
    setWindow,
    windows: securityWindows,
    view: overview && {
      ...suricataDetail(overview, now),
      failures: overview.sources
        .filter((source) => source.status === 'error')
        .map((source) => ({
          id: source.id,
          name: source.name,
          state: sourceState(source, now).detail,
          problem: sourceProblem(source.lastError, source.lastErrorStatus).title.toLowerCase(),
        })),
      /** Absent while nothing was received: empty bars would mean zero. */
      chart: overview.timelines.length > 0 && {
        title: `Alertes ${barUnit(overview.window.name)}`,
        series: barSeries(overview.timelines, overview.sources, overview.window),
        ticks: barTicks(overview.window, 8),
      },
      latest: overview.latestEvents.map((event) => eventRow(event, now)),
      latestTo: eventsPath({ tool: 'suricata' }),
    },
  }
}

export type SuricataView = NonNullable<ReturnType<typeof useSuricataPage>['view']>
