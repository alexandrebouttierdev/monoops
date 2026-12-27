import { useQuery } from '@tanstack/react-query'
import type { EChartsOption } from 'echarts'
import { useMemo, useState } from 'react'
import type { ChartStat } from '../../components/charts/MonitoringChart'
import type { LoadState } from '../../hooks/loadState'
import { useReducedMotion } from '../../hooks/useReducedMotion'
import { getSettings, type MetricSample } from '../../lib/api/monitoring'
import {
  breakGaps,
  capacityScale,
  flowScale,
  historyOption,
  timePoints,
  type HistoryLine,
} from '../../lib/charts'
import { formatBits, formatBytes, formatNumber, formatPercent } from '../../lib/format'
import { interfaceSummary } from '../../lib/host'
import { latestValue, seriesStats } from '../../lib/metrics'
import { useChartTheme } from '../../lib/theme'
import {
  availableRanges,
  resolutionLabel,
  sampleStep,
  timeRanges,
  type TimeRange,
} from '../../lib/timeRange'
import { settingsQueryKey } from '../settings/useSettings'
import { useCurrentMetricsQuery } from './queries'
import { useHostHistory, type HostHistory } from './useHostHistory'

export type HistoryChartView = {
  stats: ChartStat[]
  option: EChartsOption | null
  summary: string
  state: LoadState
}

const percentAxis = { min: 0, max: 100, interval: 25 }

/** Samples of the metric at `index`, or none when nothing was measured. */
function measured(history: HostHistory | null, index = 0): MetricSample[] {
  return history?.series[index] ?? []
}

function line(
  samples: MetricSample[],
  options: Omit<HistoryLine, 'points'>,
  factor = 1,
): HistoryLine {
  const points = breakGaps(timePoints(samples)).map(([time, value]): [number, number | null] => [
    time,
    value === null ? null : value * factor,
  ])
  return { ...options, points }
}

function useCpuChart(range: TimeRange, rangeLabel: string, current: number | null) {
  const theme = useChartTheme()
  const animate = !useReducedMotion()
  const { history, state } = useHostHistory(['cpu.percent'], range, { labels: { core: 'all' } })
  const samples = measured(history)
  const stats = seriesStats(samples)

  const option = useMemo(
    () =>
      history && measured(history).length > 0
        ? historyOption(theme, {
            from: history.from,
            to: history.to,
            axis: percentAxis,
            format: (value) => formatPercent(value),
            labelWidth: 48,
            animate,
            lines: [
              line(measured(history), { name: 'Processeur', color: theme.cpu, fill: 'down' }),
            ],
          })
        : null,
    [history, theme, animate],
  )

  const chart: HistoryChartView = {
    option,
    state,
    stats: [
      { label: 'Min', value: formatPercent(stats?.min) },
      { label: 'Moyenne', value: formatPercent(stats?.mean) },
      { label: 'Max', value: formatPercent(stats?.max) },
      { label: 'Actuel', value: formatPercent(current), strong: true },
    ],
    summary: `Processeur sur ${rangeLabel} : minimum ${formatPercent(stats?.min)}, moyenne ${formatPercent(stats?.mean)}, maximum ${formatPercent(stats?.max)}.`,
  }
  const step = sampleStep(samples)
  return { chart, resolution: step ? resolutionLabel(step) : null }
}

function useMemoryChart(range: TimeRange, rangeLabel: string, samples: MetricSample[]) {
  const theme = useChartTheme()
  const animate = !useReducedMotion()
  const total = latestValue(samples, 'memory.total')
  const { history, state } = useHostHistory(['memory.used'], range)
  const stats = seriesStats(measured(history))

  const option = useMemo(() => {
    if (!history || !total || measured(history).length === 0) return null
    return historyOption(theme, {
      from: history.from,
      to: history.to,
      axis: { min: 0, ...capacityScale(total) },
      format: (value) => formatBytes(value),
      labelWidth: 52,
      animate,
      lines: [
        line(measured(history), { name: 'Utilisée', color: theme.ram, fill: 'down' }),
        {
          name: 'Total',
          color: theme.muted,
          reference: true,
          points: [
            [history.from, total],
            [history.to, total],
          ],
        },
      ],
    })
  }, [history, total, theme, animate])

  const chart: HistoryChartView = {
    option,
    state,
    stats: [
      { label: 'Max', value: formatBytes(stats?.max) },
      { label: 'Disponible', value: formatBytes(latestValue(samples, 'memory.available')) },
      { label: 'Utilisée', value: formatBytes(latestValue(samples, 'memory.used')), strong: true },
    ],
    summary: `Mémoire utilisée sur ${rangeLabel} : minimum ${formatBytes(stats?.min)}, maximum ${formatBytes(stats?.max)}, sur ${formatBytes(total)} au total.`,
  }
  return chart
}

function useNetworkChart(range: TimeRange, rangeLabel: string, samples: MetricSample[]) {
  const theme = useChartTheme()
  const animate = !useReducedMotion()
  const [selected, setSelected] = useState<string | null>(null)
  const interfaces = interfaceSummary(samples).filter((entry) => entry.name !== 'lo')
  // The interface that carried the most traffic, until the user picks one.
  const shown = interfaces.find((entry) => entry.name === selected) ?? interfaces.at(0)
  const name = shown?.name ?? ''
  const { history, state } = useHostHistory(
    ['network.rx_bytes_per_second', 'network.tx_bytes_per_second'],
    range,
    { labels: { interface: name }, enabled: name !== '' },
  )
  const received = seriesStats(measured(history, 0))
  const sent = seriesStats(measured(history, 1))
  const highest = received || sent ? Math.max(received?.max ?? 0, sent?.max ?? 0) : null

  const option = useMemo(() => {
    if (!history) return null
    const [rx, tx] = [measured(history, 0), measured(history, 1)]
    if (rx.length === 0 && tx.length === 0) return null
    const peak = (values: MetricSample[]) =>
      values.reduce((highest, sample) => Math.max(highest, sample.value * 8), 0)
    return historyOption(theme, {
      from: history.from,
      to: history.to,
      axis: flowScale(peak(rx), peak(tx)),
      // Sent traffic is drawn under the zero line, but no flow is negative.
      format: (value) => formatBits(Math.abs(value)),
      labelWidth: 72,
      animate,
      lines: [
        line(rx, { name: 'Entrant', color: theme.net, fill: 'down' }, 8),
        line(tx, { name: 'Sortant', color: theme.accent, fill: 'up' }, -8),
      ],
    })
  }, [history, theme, animate])

  const bits = (rate: number | null | undefined) => formatBits(rate == null ? null : rate * 8)
  const chart: HistoryChartView = {
    option,
    state,
    stats: [
      { label: 'Pic', value: bits(highest) },
      { label: 'Entrant', value: bits(shown?.rxRate), strong: true, tone: 'net' },
      { label: 'Sortant', value: bits(shown?.txRate), strong: true, tone: 'accent' },
    ],
    summary: `Réseau ${name} sur ${rangeLabel} : pic entrant ${bits(received?.max)}, pic sortant ${bits(sent?.max)}.`,
  }
  return { chart, interfaces: interfaces.map((entry) => entry.name), name, setSelected }
}

/** View model of the history: a range shared by every chart of the section. */
export function useHistorySection() {
  const [range, setRange] = useState<TimeRange>('1h')
  const settings = useQuery({ queryKey: settingsQueryKey, queryFn: getSettings })
  const current = useCurrentMetricsQuery()
  const samples = current.data?.samples ?? []
  const label = timeRanges.find((entry) => entry.value === range)?.label ?? ''
  const retention = settings.data?.metricsRetentionDays

  const cpu = useCpuChart(range, label, latestValue(samples, 'cpu.percent', { core: 'all' }))
  const memory = useMemoryChart(range, label, samples)
  const network = useNetworkChart(range, label, samples)

  return {
    range,
    setRange,
    ranges: availableRanges(retention),
    context: [
      cpu.resolution,
      retention !== undefined &&
        `${formatNumber(retention)} jour${retention > 1 ? 's' : ''} conservé${retention > 1 ? 's' : ''}`,
    ]
      .filter(Boolean)
      .join(', '),
    cpu: cpu.chart,
    memory,
    network,
  }
}
