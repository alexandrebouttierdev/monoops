import { useNow } from '../../hooks/useNow'
import { useSecuritySources } from '../../hooks/useSecuritySources'
import { formatCount } from '../../lib/format'
import {
  barSeries,
  barTicks,
  crowdSecBlock,
  eventRow,
  eventsPath,
  eventTotals,
  failingSources,
  plural,
  windowLabel,
  withSeverities,
} from '../../lib/securityModule'
import { suricataBlock } from '../../lib/suricata'
import { useSecurityOverview } from '../security/useSecurityOverview'

const shownEvents = 4

/**
 * View model of the security section of the overview. Null while no source is
 * enabled: the page is then the one it was before the module.
 */
export function useSecuritySection() {
  const { sources } = useSecuritySources()
  const enabled = sources.some((source) => source.enabled)
  const overview = useSecurityOverview('24h', enabled)
  const now = new Date(useNow(5_000))
  if (!enabled) return null
  const data = overview.data
  const crowdSec = data ? crowdSecBlock(data, now) : null
  const suricata = data ? suricataBlock(data, now) : null
  return {
    error: overview.error?.message ?? null,
    retry: () => void overview.refetch(),
    isLoading: overview.isLoading,
    failing: failingSources(sources),
    crowdSec,
    suricata,
    latest: data
      ? data.latestEvents.slice(0, shownEvents).map((event) => eventRow(event, now))
      : [],
    /** What the two tools say together; never correlated, only side by side. */
    combined:
      data && crowdSec && suricata
        ? {
            title: plural(eventTotals(data.timelines)?.total ?? 0, 'événement'),
            context: `sur ${windowLabel(data.window.name)}`,
            /** Absent while no alert was ever read: empty bars would mean zero. */
            known: data.timelines.length > 0,
            series: barSeries(data.timelines, data.sources, data.window),
            ticks: barTicks(data.window, 4),
            withSeverities: withSeverities(data.timelines),
            serious: data.seriousEvents.events.map((event) => eventRow(event, now)),
            seriousLink:
              data.seriousEvents.count > data.seriousEvents.events.length
                ? `Voir les ${formatCount(data.seriousEvents.count)}`
                : 'Voir la liste',
            seriousTo: eventsPath({ severity: 'severe', period: data.window.name }),
          }
        : null,
  }
}

export type SecuritySectionModel = NonNullable<ReturnType<typeof useSecuritySection>>
