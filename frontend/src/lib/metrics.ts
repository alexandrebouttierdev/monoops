import type { MetricSample } from './api/monitoring'

export type LabelMatcher = Record<string, string>

function labelsMatch(sample: MetricSample, labels?: LabelMatcher): boolean {
  if (!labels) return true
  return Object.entries(labels).every(([key, value]) => sample.labels?.[key] === value)
}

export function sampleKey(sample: MetricSample): string {
  const labels = Object.entries(sample.labels ?? {})
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}=${value}`)
    .join(',')
  return `${sample.name}|${labels}`
}

export function latestSamples(samples: MetricSample[]): MetricSample[] {
  const latest = new Map<string, MetricSample>()
  for (const sample of samples) {
    const key = sampleKey(sample)
    const current = latest.get(key)
    if (!current || sample.recordedAt > current.recordedAt) {
      latest.set(key, sample)
    }
  }
  return Array.from(latest.values())
}

export function latestOne(
  samples: MetricSample[],
  name: string,
  labels?: LabelMatcher,
): MetricSample | undefined {
  let result: MetricSample | undefined
  for (const sample of samples) {
    if (sample.name !== name || !labelsMatch(sample, labels)) continue
    if (!result || sample.recordedAt > result.recordedAt) result = sample
  }
  return result
}

export function latestGrouped(
  samples: MetricSample[],
  name: string,
  labelKey: string,
): Map<string, MetricSample> {
  const grouped = new Map<string, MetricSample>()
  for (const sample of latestSamples(samples)) {
    if (sample.name !== name) continue
    const key = sample.labels?.[labelKey] ?? 'global'
    grouped.set(key, sample)
  }
  return grouped
}

export function series(
  samples: MetricSample[],
  name: string,
  labels?: LabelMatcher,
): MetricSample[] {
  return samples
    .filter((sample) => sample.name === name && labelsMatch(sample, labels))
    .sort((left, right) => left.recordedAt.localeCompare(right.recordedAt))
}

export function seriesByLabel(
  samples: MetricSample[],
  name: string,
  labelKey: string,
): Map<string, MetricSample[]> {
  const grouped = new Map<string, MetricSample[]>()
  for (const sample of samples) {
    if (sample.name !== name) continue
    const key = sample.labels?.[labelKey] ?? 'global'
    const values = grouped.get(key) ?? []
    values.push(sample)
    grouped.set(key, values)
  }
  for (const values of grouped.values()) {
    values.sort((left, right) => left.recordedAt.localeCompare(right.recordedAt))
  }
  return grouped
}

export function average(values: number[]): number | null {
  if (values.length === 0) return null
  return values.reduce((sum, value) => sum + value, 0) / values.length
}

/**
 * Lowest, mean and highest value of a series. Aggregated samples carry the
 * real extremes of their interval and weigh as many points as they hold.
 */
export function seriesStats(
  samples: MetricSample[],
): { min: number; mean: number; max: number } | null {
  if (samples.length === 0) return null
  let min = Infinity
  let max = -Infinity
  let sum = 0
  let weight = 0
  for (const sample of samples) {
    const count = sample.count ?? 1
    min = Math.min(min, sample.min ?? sample.value)
    max = Math.max(max, sample.max ?? sample.value)
    sum += sample.value * count
    weight += count
  }
  return weight > 0 ? { min, mean: sum / weight, max } : null
}

export function latestValue(
  samples: MetricSample[],
  name: string,
  labels?: LabelMatcher,
): number | null {
  return latestOne(samples, name, labels)?.value ?? null
}

/** "key=value · key=value", or an em dash for a series without labels. */
export function labelsText(labels: Record<string, string> | null | undefined): string {
  const entries = Object.entries(labels ?? {})
  return entries.length > 0 ? entries.map(([key, value]) => `${key}=${value}`).join(' · ') : '—'
}
