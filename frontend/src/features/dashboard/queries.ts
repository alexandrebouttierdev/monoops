import { useQuery } from '@tanstack/react-query'
import { listAlertRules } from '../../lib/api/alerts'
import {
  getCurrentHostMetrics,
  getDashboard,
  listContainers,
  type CurrentMetrics,
} from '../../lib/api/monitoring'
import { withoutSnapImages } from '../../lib/host'
import { useRefreshInterval } from '../../lib/refresh'
import { alertRulesQueryKey } from '../alerts/queryKeys'

// Queries read by several zones of the overview. The keys are those of the
// other pages: one request each, whatever the number of readers.

function withoutImages({ samples, status, lastSuccessAt }: CurrentMetrics) {
  const kept = withoutSnapImages(samples)
  return { samples: kept.samples, ignoredImages: kept.ignored, status, lastSuccessAt }
}

export function useDashboardQuery() {
  const refreshInterval = useRefreshInterval()
  return useQuery({
    queryKey: ['dashboard'],
    queryFn: getDashboard,
    refetchInterval: refreshInterval || false,
  })
}

/** Current samples of the machine, Snap images left out of the volumes. */
export function useCurrentMetricsQuery() {
  const refreshInterval = useRefreshInterval()
  return useQuery({
    queryKey: ['host', 'current-metrics'],
    queryFn: getCurrentHostMetrics,
    refetchInterval: refreshInterval || false,
    select: withoutImages,
  })
}

/** Alert rules: the thresholds of the gauges and of the volumes. */
export function useAlertRulesQuery() {
  return useQuery({ queryKey: alertRulesQueryKey, queryFn: listAlertRules })
}

export function useContainersQuery() {
  const refreshInterval = useRefreshInterval()
  return useQuery({
    queryKey: ['containers', false],
    queryFn: () => listContainers(false),
    refetchInterval: refreshInterval || false,
  })
}
