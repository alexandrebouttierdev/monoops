import { useQuery } from '@tanstack/react-query'
import { loadState } from '../../hooks/loadState'
import { getHostMetrics, stepForRange, type MetricSample } from '../../lib/api/monitoring'
import { useRefreshInterval } from '../../lib/refresh'
import { rangeMilliseconds, type TimeRange } from '../../lib/timeRange'

/** Root key of the histories of the overview. */
export const historyQueryKey = ['host', 'metrics', 'overview'] as const

export type HostHistory = { from: number; to: number; series: MetricSample[][] }

/** An aggregated point is at least one minute long: no need to ask more often. */
export function historyInterval(refreshInterval: number, range: TimeRange): number | false {
  if (!refreshInterval) return false
  return range === '15m' ? Math.max(refreshInterval, 15_000) : 60_000
}

/**
 * History of one or several metrics over the same window, one series per
 * metric. While another range loads, the previous one stays on screen, but
 * never under the name of another label (interface).
 */
export function useHostHistory(
  metrics: string[],
  range: TimeRange,
  options: { labels?: Record<string, string>; enabled?: boolean } = {},
) {
  const refreshInterval = useRefreshInterval()
  const scope = JSON.stringify([metrics, options.labels ?? {}])
  const query = useQuery({
    queryKey: [...historyQueryKey, scope, range],
    queryFn: async (): Promise<HostHistory> => {
      const to = new Date()
      const from = new Date(to.getTime() - rangeMilliseconds(range))
      const step = stepForRange(to.getTime() - from.getTime())
      const series = await Promise.all(
        metrics.map((metric) => getHostMetrics(metric, from, { to, step, labels: options.labels })),
      )
      return { from: from.getTime(), to: to.getTime(), series }
    },
    enabled: options.enabled ?? true,
    refetchInterval: historyInterval(refreshInterval, range),
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[historyQueryKey.length] === scope ? previous : undefined,
  })
  return { history: query.data ?? null, state: loadState(query) }
}
