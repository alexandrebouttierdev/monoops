import { describe, expect, it } from 'vitest'
import type { MetricSample } from './api/monitoring'
import {
  availableRanges,
  rangeMilliseconds,
  resolutionLabel,
  sampleStep,
  trendStep,
} from './timeRange'

const values = (days: number | undefined) => availableRanges(days).map((entry) => entry.value)

describe('availableRanges', () => {
  it('offers seven days only when the retention covers them', () => {
    expect(values(1)).toEqual(['15m', '1h', '6h', '24h'])
    expect(values(6)).toEqual(['15m', '1h', '6h', '24h'])
    expect(values(7)).toEqual(['15m', '1h', '6h', '24h', '7d'])
  })

  it('leaves out what an unknown retention may not cover', () => {
    expect(values(undefined)).toEqual(['15m', '1h', '6h', '24h'])
  })
})

describe('range helpers', () => {
  it('gives the length and the resolution of a range', () => {
    expect(rangeMilliseconds('15m')).toBe(900_000)
    expect(resolutionLabel('raw')).toBe('mesures brutes')
    expect(resolutionLabel('5m')).toBe('moyennes sur 5 min')
  })

  it('reads the step from the samples, not from the request', () => {
    const samples = (minutes: number, count?: number) =>
      [0, 1, 2].map((index): MetricSample => ({
        name: 'cpu.percent',
        value: 1,
        unit: 'percent',
        labels: null,
        recordedAt: new Date(index * minutes * 60_000).toISOString(),
        count,
      }))
    expect(sampleStep([])).toBeNull()
    expect(sampleStep(samples(0.2))).toBe('raw')
    expect(sampleStep(samples(1, 6))).toBe('1m')
    expect(sampleStep(samples(5, 30))).toBe('5m')
    expect(sampleStep(samples(60, 360))).toBe('1h')
  })

  it('reads trends with a coarse step', () => {
    expect(trendStep('6h')).toBe('5m')
    expect(trendStep('24h')).toBe('1h')
  })
})
