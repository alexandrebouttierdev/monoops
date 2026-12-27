import type { MetricSample, MetricStep } from './api/monitoring'
import { timePoints, usualSpacing } from './charts'

export type TimeRange = '15m' | '1h' | '6h' | '24h' | '7d'

const minute = 60 * 1000
const day = 24 * 60 * minute

export const timeRanges: ReadonlyArray<{ value: TimeRange; label: string; milliseconds: number }> =
  [
    { value: '15m', label: '15 min', milliseconds: 15 * minute },
    { value: '1h', label: '1 h', milliseconds: 60 * minute },
    { value: '6h', label: '6 h', milliseconds: 6 * 60 * minute },
    { value: '24h', label: '24 h', milliseconds: day },
    { value: '7d', label: '7 j', milliseconds: 7 * day },
  ]

export function rangeMilliseconds(range: TimeRange): number {
  return timeRanges.find((entry) => entry.value === range)?.milliseconds ?? day
}

/**
 * Ranges the retained history can fill. The API keeps at least one day, so
 * only the longer ranges depend on the retention; unknown, they are left out.
 */
export function availableRanges(retentionDays: number | undefined) {
  return timeRanges.filter((entry) => entry.milliseconds <= Math.max(retentionDays ?? 1, 1) * day)
}

/** What one point of the chart stands for. */
export function resolutionLabel(step: MetricStep): string {
  return {
    raw: 'mesures brutes',
    '1m': 'moyennes sur 1 min',
    '5m': 'moyennes sur 5 min',
    '1h': 'moyennes sur 1 h',
  }[step]
}

/**
 * Step the samples really have: the client moves to a coarser one when the
 * range holds too many points. Only aggregated samples carry a count.
 */
export function sampleStep(samples: MetricSample[]): MetricStep | null {
  if (samples.length === 0) return null
  if (samples.every((sample) => sample.count === undefined)) return 'raw'
  const spacing = usualSpacing(timePoints(samples))
  if (spacing <= 2 * minute) return '1m'
  return spacing <= 10 * minute ? '5m' : '1h'
}

/** Step wide enough to read a slow trend with few points. */
export function trendStep(range: TimeRange): MetricStep {
  return rangeMilliseconds(range) <= 6 * 60 * minute ? '5m' : '1h'
}
