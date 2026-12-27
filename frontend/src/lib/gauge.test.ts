import { describe, expect, it } from 'vitest'
import type { AlertRule } from './api/alerts'
import {
  defaultPercentThresholds,
  dialArc,
  dialOffset,
  dialZones,
  gaugeLevel,
  gaugeLevelLabel,
  noThresholds,
  ruleThresholds,
} from './gauge'

function rule(overrides: Partial<AlertRule> & { params: AlertRule['params'] }): AlertRule {
  return {
    id: 'rule',
    name: 'Rule',
    type: 'host_metric',
    severity: 'warning',
    enabled: true,
    default: false,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
    ...overrides,
  }
}

const disk = rule({
  params: { metric: 'filesystem.percent', operator: '>', threshold: 85, forSeconds: 300 },
})

describe('dial geometry', () => {
  it('maps a value to its share of the 270° dial and clamps it', () => {
    expect(dialOffset(50, 100)).toBe(135)
    expect(dialOffset(150, 100)).toBe(270)
    expect(dialOffset(-5, 100)).toBe(0)
    expect(dialOffset(10, 0)).toBe(0)
    expect(dialOffset(Number.NaN, 100)).toBe(0)
  })

  it('draws no path for an empty arc and flags the large ones', () => {
    expect(dialArc(80, 10, 10)).toBe('')
    expect(dialArc(80, 0, 90)).toContain(' 0 0 1 ')
    expect(dialArc(80)).toContain(' 0 1 1 ')
  })

  it('places the high zone before the critical one', () => {
    expect(dialZones({ high: 80, critical: 90, fromRules: true }, 100)).toEqual({
      high: [216, 243],
      critical: [243, 270],
    })
    expect(dialZones({ high: 90, critical: 80, fromRules: true }, 100).high).toBeNull()
    expect(dialZones(noThresholds, 100)).toEqual({ high: null, critical: null })
  })
})

describe('gaugeLevel', () => {
  it('compares strictly, critical first', () => {
    expect(gaugeLevel(80, defaultPercentThresholds)).toBe('normal')
    expect(gaugeLevel(80.1, defaultPercentThresholds)).toBe('high')
    expect(gaugeLevel(95, defaultPercentThresholds)).toBe('critical')
  })

  it('does not call a value normal without a threshold or a measure', () => {
    expect(gaugeLevel(42, noThresholds)).toBeNull()
    expect(gaugeLevel(null, defaultPercentThresholds)).toBeNull()
    expect(gaugeLevelLabel(null)).toBe('Sans seuil')
  })
})

describe('ruleThresholds', () => {
  it('reads the threshold of an enabled rule by severity', () => {
    const critical = rule({
      ...disk,
      severity: 'critical',
      params: { ...disk.params, threshold: 95 },
    })
    expect(ruleThresholds([disk, critical], 'filesystem.percent')).toEqual({
      high: 85,
      critical: 95,
      fromRules: true,
    })
  })

  it('ignores disabled rules, other metrics and the opposite operator', () => {
    const below = rule({ params: { ...disk.params, operator: '<' } })
    expect(ruleThresholds([{ ...disk, enabled: false }], 'filesystem.percent')).toBeNull()
    expect(ruleThresholds([disk], 'cpu.percent')).toBeNull()
    expect(ruleThresholds([below], 'filesystem.percent')).toBeNull()
  })

  it('keeps the first threshold reached among rules of the same severity', () => {
    const earlier = rule({ params: { ...disk.params, threshold: 70 } })
    expect(ruleThresholds([disk, earlier], 'filesystem.percent')?.high).toBe(70)
  })

  it('applies a labelled rule only to its own series', () => {
    const boot = rule({ params: { ...disk.params, labels: { mountpoint: '/boot' } } })
    expect(ruleThresholds([boot], 'filesystem.percent')).toBeNull()
    expect(
      ruleThresholds([boot], 'filesystem.percent', { scope: { mountpoint: '/boot' } })?.high,
    ).toBe(85)
  })

  it('turns a remaining-memory rule into a used-memory threshold', () => {
    const memory = rule({
      params: { metric: 'memory.available_percent', operator: '<', threshold: 10, forSeconds: 300 },
    })
    expect(ruleThresholds([memory], 'memory.available_percent', { remaining: true })?.high).toBe(90)
  })
})
