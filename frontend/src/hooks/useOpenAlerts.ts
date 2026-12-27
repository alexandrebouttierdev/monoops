import { useQuery } from '@tanstack/react-query'
import { alertsQueryKey } from '../features/alerts/queryKeys'
import { listAlerts } from '../lib/api/alerts'
import { useRefreshInterval } from '../lib/refresh'

/** Open alerts, shared by the navigation, the header and the overview. */
export function useOpenAlerts() {
  const refreshInterval = useRefreshInterval()
  const query = useQuery({
    queryKey: [...alertsQueryKey, 'open'],
    queryFn: () => listAlerts('open'),
    refetchInterval: refreshInterval || false,
  })
  const alerts = query.data ?? []
  const active = alerts.filter((alert) => !alert.silenced)
  return {
    alerts,
    /** False until the list was read once: unknown is not "no alert". */
    known: query.data !== undefined,
    isLoading: query.isLoading,
    error: query.error,
    /** Open alerts not covered by a silence, for the badges. */
    activeCount: active.length,
    hasCritical: active.some((alert) => alert.severity === 'critical'),
  }
}
