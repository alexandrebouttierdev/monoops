import type { AlertRule } from './api/alerts'

/** Level of a measured value against its thresholds; null without threshold. */
export type GaugeLevel = 'normal' | 'high' | 'critical'

export type GaugeThresholds = {
  high: number | null
  critical: number | null
  /** False when the marks are the default ones, not those of an alert rule. */
  fromRules: boolean
}

/** Marks shown when no alert rule watches the metric (same as usageTone). */
export const defaultPercentThresholds: GaugeThresholds = {
  high: 80,
  critical: 90,
  fromRules: false,
}

export const noThresholds: GaugeThresholds = { high: null, critical: null, fromRules: false }

/** The dial spans 270°, from bottom left to bottom right (SVG angles). */
export const dialStart = 135
export const dialSweep = 270
export const dialCenter = 100

function clampRatio(value: number, max: number): number {
  if (!Number.isFinite(value) || max <= 0) return 0
  return Math.min(Math.max(value / max, 0), 1)
}

/** Share of the dial covered by a value, in degrees from its start. */
export function dialOffset(value: number, max: number): number {
  return dialSweep * clampRatio(value, max)
}

function dialPoint(radius: number, angle: number): string {
  const radians = (angle * Math.PI) / 180
  const x = dialCenter + radius * Math.cos(radians)
  const y = dialCenter + radius * Math.sin(radians)
  return `${x.toFixed(2)} ${y.toFixed(2)}`
}

/** SVG path of a dial arc between two offsets in degrees; empty when null. */
export function dialArc(radius: number, from = 0, to = dialSweep): string {
  if (to - from < 0.05) return ''
  const large = to - from > 180 ? 1 : 0
  const start = dialPoint(radius, dialStart + from)
  const end = dialPoint(radius, dialStart + to)
  return `M ${start} A ${radius} ${radius} 0 ${large} 1 ${end}`
}

/** Graduations of the dial: one every 2 %, longer every 20 %. */
export function dialTicks(outer: number, minor: number, major: number): string {
  return Array.from({ length: 51 }, (_, index) => {
    const angle = dialStart + (dialSweep * index) / 50
    const inner = outer - (index % 10 === 0 ? major : minor)
    return `M ${dialPoint(inner, angle)} L ${dialPoint(outer, angle)}`
  }).join(' ')
}

/** Offsets, in degrees, of the coloured zones of the outer scale. */
export function dialZones(
  thresholds: GaugeThresholds,
  max: number,
): { high: [number, number] | null; critical: [number, number] | null } {
  const { high, critical } = thresholds
  const highEnd = critical ?? max
  return {
    high:
      high !== null && high < highEnd ? [dialOffset(high, max), dialOffset(highEnd, max)] : null,
    critical: critical !== null && critical < max ? [dialOffset(critical, max), dialSweep] : null,
  }
}

export function gaugeLevel(value: number | null, thresholds: GaugeThresholds): GaugeLevel | null {
  if (value === null || (thresholds.high === null && thresholds.critical === null)) return null
  if (thresholds.critical !== null && value > thresholds.critical) return 'critical'
  if (thresholds.high !== null && value > thresholds.high) return 'high'
  return 'normal'
}

function appliesTo(rule: AlertRule, metric: string, scope: Record<string, string>): boolean {
  if (!rule.enabled || rule.type !== 'host_metric' || rule.params.metric !== metric) return false
  return Object.entries(rule.params.labels ?? {}).every(([key, value]) => scope[key] === value)
}

/**
 * Thresholds of a gauge, read from the enabled alert rules of its metric. The
 * scope is the label set of the displayed series: a rule limited to another
 * series is ignored. `remaining` is for metrics that count what is left
 * (memory.available_percent): the rule fires below n, the gauge above 100 - n.
 * With several rules of the same severity, the first one reached wins.
 */
export function ruleThresholds(
  rules: AlertRule[],
  metric: string,
  options: { scope?: Record<string, string>; remaining?: boolean } = {},
): GaugeThresholds | null {
  const operators = options.remaining ? ['<', '<='] : ['>', '>=']
  const lowest = (severity: 'warning' | 'critical'): number | null => {
    const values = rules
      .filter((rule) => rule.severity === severity && appliesTo(rule, metric, options.scope ?? {}))
      .filter((rule) => operators.includes(rule.params.operator ?? ''))
      .map((rule) => rule.params.threshold)
      .filter((value): value is number => value !== undefined)
      .map((value) => (options.remaining ? 100 - value : value))
    return values.length > 0 ? Math.min(...values) : null
  }
  const high = lowest('warning')
  const critical = lowest('critical')
  return high === null && critical === null ? null : { high, critical, fromRules: true }
}

const levelLabels: Record<GaugeLevel, string> = {
  normal: 'Normal',
  high: 'Élevé',
  critical: 'Critique',
}

export function gaugeLevelLabel(level: GaugeLevel | null): string {
  return level ? levelLabels[level] : 'Sans seuil'
}
