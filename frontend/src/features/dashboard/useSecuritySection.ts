import { useNow } from '../../hooks/useNow'
import { useSecuritySources } from '../../hooks/useSecuritySources'
import { crowdSecBlock, eventRow } from '../../lib/securityModule'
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
  return {
    error: overview.error?.message ?? null,
    retry: () => void overview.refetch(),
    isLoading: overview.isLoading,
    crowdSec: data ? crowdSecBlock(data, now) : null,
    latest: data
      ? data.latestEvents.slice(0, shownEvents).map((event) => eventRow(event, now))
      : [],
  }
}
