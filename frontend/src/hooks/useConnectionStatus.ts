import { freshness } from '../lib/health'
import { useRefreshInterval } from '../lib/refresh'
import { useHost } from './useHost'
import { useNow } from './useNow'

/** How fresh the data on screen is, whatever the page. */
export function useConnectionStatus() {
  const { host, unreachable, failed } = useHost()
  const paused = useRefreshInterval() === 0
  const now = useNow(1_000)
  return freshness({
    unreachable,
    failed,
    status: host?.collector.status,
    lastSuccessAt: host?.collector.lastSuccessAt,
    paused,
    now,
  })
}
