import { describe, expect, it } from 'vitest'
import type { MetricSample } from './api/monitoring'
import { labelsText, seriesStats } from './metrics'

describe('labelsText', () => {
  it('joins labels or shows a dash', () => {
    expect(labelsText({ core: '0', host: 'a' })).toBe('core=0 · host=a')
    expect(labelsText(null)).toBe('—')
    expect(labelsText({})).toBe('—')
  })
})

describe('seriesStats', () => {
  const sample = (value: number, extra: Partial<MetricSample> = {}): MetricSample => ({
    name: 'cpu.percent',
    value,
    unit: 'percent',
    labels: null,
    recordedAt: '2026-12-27T10:00:00Z',
    ...extra,
  })

  it('summarises raw values', () => {
    expect(seriesStats([sample(10), sample(30)])).toEqual({ min: 10, mean: 20, max: 30 })
    expect(seriesStats([])).toBeNull()
  })

  it('uses the real extremes and weights of aggregated samples', () => {
    expect(
      seriesStats([
        sample(10, { min: 2, max: 95, count: 3 }),
        sample(50, { min: 40, max: 60, count: 1 }),
      ]),
    ).toEqual({ min: 2, mean: 20, max: 95 })
  })
})
