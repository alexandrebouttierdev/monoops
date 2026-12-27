import type { GaugeState, GaugeTone } from '../../components/ui/MetricGauge'
import type { AlertRule } from '../../lib/api/alerts'
import type { MetricSample } from '../../lib/api/monitoring'
import { formatBytes, formatCount, formatLoad, formatNumber, formatPercent } from '../../lib/format'
import {
  defaultPercentThresholds,
  gaugeLevel,
  noThresholds,
  ruleThresholds,
  type GaugeLevel,
  type GaugeThresholds,
} from '../../lib/gauge'
import { busiestCore, filesystemSummary, temperatureSensors } from '../../lib/host'
import { latestValue } from '../../lib/metrics'
import { useAlertRulesQuery, useCurrentMetricsQuery } from './queries'
import { fullestVolume } from './volumes'

export type ResourceGauge = {
  key: string
  title: string
  /** Page that details this resource. */
  to: string
  context: string
  value: number | null
  display: string
  unit: string
  caption?: string
  tone: GaugeTone
  level: GaugeLevel | null
  thresholds: GaugeThresholds
  state: GaugeState
  details: Array<{ label: string; value: string }>
}

function thresholdLine(thresholds: GaugeThresholds, unit: string, rulesFailed: boolean) {
  if (rulesFailed) return { label: 'Règles d’alerte', value: 'illisibles' }
  if (!thresholds.fromRules) return { label: 'Règle d’alerte', value: 'aucune' }
  const { high, critical } = thresholds
  const main = high ?? critical
  const second =
    high !== null && critical !== null ? `, puis ${formatNumber(critical)} ${unit}` : ''
  return { label: 'Alerte à', value: `${formatNumber(main, 1)} ${unit}${second}` }
}

/** One gauge per resource, from the current samples and the alert rules. */
function buildGauges(
  samples: MetricSample[],
  rules: AlertRule[],
  rulesFailed: boolean,
): Array<Omit<ResourceGauge, 'state'>> {
  const alertLine = (thresholds: GaugeThresholds, unit = '%') =>
    thresholdLine(thresholds, unit, rulesFailed)

  const cpu = latestValue(samples, 'cpu.percent', { core: 'all' })
  const cores = latestValue(samples, 'cpu.cores')
  const load1 = latestValue(samples, 'cpu.load1')
  const busiest = busiestCore(samples)
  const cpuThresholds =
    ruleThresholds(rules, 'cpu.percent', { scope: { core: 'all' } }) ?? defaultPercentThresholds

  const memoryTotal = latestValue(samples, 'memory.total')
  const memoryUsed = latestValue(samples, 'memory.used')
  const memory = memoryTotal && memoryUsed !== null ? (memoryUsed / memoryTotal) * 100 : null
  const memoryThresholds =
    ruleThresholds(rules, 'memory.available_percent', { remaining: true }) ??
    defaultPercentThresholds

  const storage = filesystemSummary(samples)
  // The total can hide a full volume: the level is the one of the worst.
  const fullest = fullestVolume(storage.distinct, rules)

  const sensors = temperatureSensors(samples)
  const hottest = sensors.at(0)
  const heatThresholds =
    ruleThresholds(rules, 'temperature.celsius', {
      scope: hottest ? { sensor: hottest.name } : {},
    }) ?? noThresholds

  const gauges: Array<Omit<ResourceGauge, 'state'>> = [
    {
      key: 'cpu',
      title: 'Processeur',
      to: '/metrics',
      context: cores ? `${formatCount(cores)} cœurs` : '',
      value: cpu,
      display: formatNumber(cpu, 1),
      unit: '%',
      caption: cores && load1 !== null ? `charge ${formatLoad(load1)} sur ${cores}` : undefined,
      tone: 'cpu',
      level: gaugeLevel(cpu, cpuThresholds),
      thresholds: cpuThresholds,
      details: [
        {
          label: 'Cœur le plus actif',
          value: busiest ? `n° ${busiest.core}, ${formatPercent(busiest.percent, 0)}` : '—',
        },
        {
          label: 'Charge par cœur',
          value: cores && load1 !== null ? formatLoad(load1 / cores) : '—',
        },
        alertLine(cpuThresholds),
      ],
    },
    {
      key: 'memory',
      title: 'Mémoire',
      to: '/host',
      context: formatBytes(memoryTotal),
      value: memory,
      display: formatNumber(memory, 1),
      unit: '%',
      caption: memoryUsed !== null ? `${formatBytes(memoryUsed)} utilisés` : undefined,
      tone: 'ram',
      level: gaugeLevel(memory, memoryThresholds),
      thresholds: memoryThresholds,
      details: [
        { label: 'Disponible', value: formatBytes(latestValue(samples, 'memory.available')) },
        { label: 'Cache', value: formatBytes(latestValue(samples, 'memory.cached')) },
        {
          label: 'Swap',
          value: `${formatBytes(latestValue(samples, 'swap.used'))} / ${formatBytes(latestValue(samples, 'swap.total'))}`,
        },
        alertLine(memoryThresholds),
      ],
    },
    {
      key: 'storage',
      title: 'Stockage',
      to: '/storage',
      context: `${formatCount(storage.volumes)} volume${storage.volumes > 1 ? 's' : ''}`,
      value: storage.percent,
      display: formatNumber(storage.percent, 1),
      unit: '%',
      caption:
        storage.total > 0
          ? `${formatBytes(storage.used)} / ${formatBytes(storage.total)}`
          : undefined,
      tone: 'accent',
      level: fullest?.level ?? null,
      thresholds: fullest?.thresholds ?? defaultPercentThresholds,
      details: [
        { label: 'Libre', value: storage.total > 0 ? formatBytes(storage.available) : '—' },
        {
          label: 'Le plus rempli',
          value: fullest ? `${formatPercent(fullest.percent, 0)} sur ${fullest.mountpoint}` : '—',
        },
        alertLine(fullest?.thresholds ?? noThresholds),
      ],
    },
  ]
  // Not every machine has sensors: no gauge rather than an empty one.
  if (hottest)
    gauges.push({
      key: 'temperature',
      title: 'Température',
      to: '/host',
      context: `${formatCount(sensors.length)} capteur${sensors.length > 1 ? 's' : ''}`,
      value: hottest.value,
      display: formatNumber(hottest.value),
      unit: '°C',
      caption: 'capteur le plus chaud',
      tone: 'accent',
      level: gaugeLevel(hottest.value, heatThresholds),
      thresholds: heatThresholds,
      details: [
        ...sensors
          .slice(0, 2)
          .map((sensor) => ({ label: sensor.name, value: `${formatNumber(sensor.value)} °C` })),
        alertLine(heatThresholds, '°C'),
      ],
    })
  return gauges
}

/** View model of the gauges; old values stay on screen, marked as such. */
export function useResourceGauges(): ResourceGauge[] {
  const current = useCurrentMetricsQuery()
  const rules = useAlertRulesQuery()
  const fresh =
    !current.isError && current.fetchStatus !== 'paused' && current.data?.status === 'ok'

  return buildGauges(current.data?.samples ?? [], rules.data?.rules ?? [], rules.isError).map(
    (gauge) => ({
      ...gauge,
      state: gauge.value === null ? 'none' : fresh ? 'ok' : 'stale',
    }),
  )
}
