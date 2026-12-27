import { useQuery } from '@tanstack/react-query'
import type { ProgressTone } from '../../components/ui/ProgressBar'
import { getHostMetrics, type MetricSample } from '../../lib/api/monitoring'
import { formatBytes, formatPercent, formatShortTime, formatSizeChange } from '../../lib/format'
import type { GaugeLevel } from '../../lib/gauge'
import { filesystemSummary } from '../../lib/host'
import { useRefreshInterval } from '../../lib/refresh'
import { rangeMilliseconds, timeRanges, trendStep, type TimeRange } from '../../lib/timeRange'
import { useAlertRulesQuery, useCurrentMetricsQuery } from './queries'
import { historyInterval, historyQueryKey } from './useHostHistory'
import { volumeLevel } from './volumes'

const shownVolumes = 4

const tones: Record<GaugeLevel, ProgressTone> = {
  normal: 'accent',
  high: 'warning',
  critical: 'danger',
}

/** Used space of each volume over the range, a few points each. */
async function getUsage(mountpoints: string[], range: TimeRange) {
  const to = new Date()
  const from = new Date(to.getTime() - rangeMilliseconds(range))
  const step = trendStep(range)
  const usage = await Promise.all(
    mountpoints.map((mountpoint) =>
      getHostMetrics('filesystem.used', from, { to, step, labels: { mountpoint } }),
    ),
  )
  return { from: from.getTime(), usage: new Map(mountpoints.map((name, i) => [name, usage[i]])) }
}

/** "variation sur 24 h", or since when it is known if the history is shorter. */
function changeContext(from: number, range: TimeRange, series: MetricSample[][]): string {
  const starts = series.flatMap((samples) =>
    samples.slice(0, 1).map((s) => Date.parse(s.recordedAt)),
  )
  if (starts.length === 0) return 'variation inconnue'
  const first = Math.min(...starts)
  const label = timeRanges.find((entry) => entry.value === range)?.label ?? ''
  return first - from > rangeMilliseconds(range) * 0.4
    ? `variation depuis ${formatShortTime(new Date(first))}`
    : `variation sur ${label}`
}

/** View model of the volumes: how full, and how fast they fill. */
export function useVolumesPanel(range: TimeRange) {
  const refreshInterval = useRefreshInterval()
  const current = useCurrentMetricsQuery()
  const rules = useAlertRulesQuery()
  const entries = filesystemSummary(current.data?.samples ?? []).distinct
  const shown = entries.slice(0, shownVolumes)
  const mountpoints = shown.map((entry) => entry.mountpoint)
  const trend = useQuery({
    queryKey: [...historyQueryKey, 'filesystem.used', range, mountpoints],
    queryFn: () => getUsage(mountpoints, range),
    enabled: mountpoints.length > 0,
    refetchInterval: historyInterval(refreshInterval, range) && 60_000,
  })

  return {
    volumes: shown.map((entry) => {
      const volume = volumeLevel(entry, rules.data?.rules ?? [])
      const samples = trend.data?.usage.get(entry.mountpoint) ?? []
      const first = samples.at(0)
      return {
        mountpoint: volume.mountpoint,
        usage: `${formatBytes(volume.used)} / ${formatBytes(volume.total)}`,
        percent: volume.percent,
        percentText: formatPercent(volume.percent),
        tone: volume.level ? tones[volume.level] : ('accent' as const),
        /** Alert mark on the bar, in percent; none without a rule. */
        mark: volume.thresholds.fromRules
          ? (volume.thresholds.high ?? volume.thresholds.critical)
          : null,
        change: first ? formatSizeChange(volume.used - first.value) : null,
        history: samples.map((sample) => (sample.value / volume.total) * 100),
      }
    }),
    context: trend.data
      ? changeContext(trend.data.from, range, Array.from(trend.data.usage.values()))
      : null,
    trendFailed: trend.isError,
    retryTrend: () => void trend.refetch(),
    hidden: entries.length - shown.length,
    ignoredImages: current.data?.ignoredImages ?? 0,
  }
}
