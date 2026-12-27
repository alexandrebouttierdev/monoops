import type { EChartsOption, TooltipComponentOption, XAXisComponentOption } from 'echarts'
import type { useChartTheme } from './theme'

type ChartTheme = ReturnType<typeof useChartTheme>

/** Value of a sample, as a time-axis line series expects it. */
export type TimePoint = [number, number]

const tooltipTimeFormat = new Intl.DateTimeFormat('fr-FR', {
  day: '2-digit',
  month: '2-digit',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

/** Full local date and time of a tooltip header, to the second. */
export function formatTooltipTime(value: string | number | Date): string {
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return tooltipTimeFormat.format(date)
}

/** Samples as `[timestamp, value]` pairs, sorted by time, for a time axis. */
export function timePoints(samples: Array<{ recordedAt: string; value: number }>): TimePoint[] {
  return samples
    .map((sample): TimePoint => [new Date(sample.recordedAt).getTime(), sample.value])
    .filter(([timestamp]) => Number.isFinite(timestamp))
    .sort((left, right) => left[0] - right[0])
}

/** A chart point; a null value breaks the line. */
export type GapPoint = [number, number | null]

/** Median time between two points, in milliseconds; 0 under two points. */
export function usualSpacing(points: TimePoint[]): number {
  const spacings = points.slice(1).map((point, index) => point[0] - points[index][0])
  return spacings.sort((left, right) => left - right)[Math.floor(spacings.length / 2)] ?? 0
}

/**
 * Breaks the line where the collection stopped: a hole wider than three times
 * the usual spacing gets a null point, so that no stroke crosses it.
 */
export function breakGaps(points: TimePoint[]): GapPoint[] {
  if (points.length < 3) return points
  const usual = usualSpacing(points)
  return points.flatMap((point, index): GapPoint[] => {
    const previous = points[index - 1]
    return previous && usual > 0 && point[0] - previous[0] > 3 * usual
      ? [[previous[0] + usual, null], point]
      : [point]
  })
}

/** "#rrggbb" with an opacity, for the canvas, which knows no CSS variable. */
export function withAlpha(hex: string, alpha: number): string {
  const channels = [1, 3, 5].map((start) => Number.parseInt(hex.slice(start, start + 2), 16))
  return `rgba(${channels.join(', ')}, ${alpha})`
}

/** Fill of a line: its colour fading towards the zero line. */
export function areaFade(hex: string, direction: 'down' | 'up' = 'down') {
  const [y, y2] = direction === 'down' ? [0, 1] : [1, 0]
  return {
    color: {
      type: 'linear' as const,
      x: 0,
      y,
      x2: 0,
      y2,
      colorStops: [
        { offset: 0, color: withAlpha(hex, 0.24) },
        { offset: 1, color: withAlpha(hex, 0.02) },
      ],
    },
  }
}

/** Round axis for a capacity: about four steps, the last one above the total. */
export function capacityScale(total: number, unit = 1024 ** 3): { max: number; interval: number } {
  const size = total / unit
  const magnitude = 2 ** Math.ceil(Math.log2(Math.max(size, 2 ** -10) / 5))
  return { interval: magnitude * unit, max: Math.ceil(size / magnitude) * magnitude * unit }
}

/** Symmetric-friendly axis for a flow shown above and below zero. */
export function flowScale(
  above: number,
  below: number,
): { min: number; max: number; interval: number } {
  // Under 1 Kbit/s the line would only magnify noise.
  const raw = Math.max(above + below, 1000) / 4
  const magnitude = 10 ** Math.floor(Math.log10(raw))
  const step = [1, 2, 5, 10].find((factor) => factor * magnitude >= raw) ?? 10
  const interval = step * magnitude
  return {
    interval,
    max: Math.max(Math.ceil(above / interval), 1) * interval,
    min: -Math.max(Math.ceil(below / interval), 1) * interval,
  }
}

/**
 * The value a tooltip row shows: ECharts hands either the bare value or, for
 * a `[time, value]` point, the whole pair.
 */
export function tooltipValue(value: unknown): number | null {
  const raw = Array.isArray(value) ? value[value.length - 1] : value
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : null
}

/**
 * Tooltip of a chart triggered by the axis: the header is the local date and
 * time of the hovered point, each row its value in the series unit.
 */
export function axisTooltip(
  theme: ChartTheme,
  formatValue: (value: number | null) => string,
  options: { shadow?: boolean } = {},
): TooltipComponentOption {
  return {
    trigger: 'axis',
    backgroundColor: theme.tooltipBackground,
    borderColor: theme.tooltipBorder,
    textStyle: { color: theme.tooltipText, fontSize: 11 },
    axisPointer: {
      type: options.shadow ? 'shadow' : 'line',
      label: { formatter: (params) => formatTooltipTime(params.value as string | number) },
    },
    valueFormatter: (value) => formatValue(tooltipValue(value)),
  }
}

/**
 * Time x-axis: ECharts places the ticks on round instants and each label
 * shows only what changes at that level (date at midnight, time otherwise,
 * seconds when the span is short), in the browser's time zone.
 */
export function timeAxis(theme: ChartTheme): XAXisComponentOption {
  return {
    type: 'time',
    boundaryGap: ['0%', '0%'],
    axisTick: { show: false },
    axisLine: { lineStyle: { color: theme.axis } },
    splitLine: { show: false },
    axisLabel: {
      color: theme.muted,
      fontSize: 10,
      hideOverlap: true,
      formatter: {
        year: '{yyyy}',
        month: '{dd}/{MM}',
        day: '{dd}/{MM}',
        hour: '{HH}:{mm}',
        minute: '{HH}:{mm}',
        second: '{HH}:{mm}:{ss}',
        millisecond: '{HH}:{mm}:{ss}',
      },
    },
  }
}

const tickMinutes = [1, 2, 5, 10, 15, 30, 60, 120, 180, 240, 360, 720, 1440, 2880]

/**
 * Round local times between two instants, `most` at the most. The ticks ECharts
 * chooses for a narrow time axis are uneven.
 */
export function timeTicks(from: number, to: number, most = 7): number[] {
  const span = (to - from) / 60_000
  const step = tickMinutes.find((minutes) => span / minutes <= most) ?? Math.ceil(span / most)
  const ticks: number[] = []
  const tick = new Date(from)
  tick.setHours(0, 0, 0, 0)
  // Local arithmetic: midnight stays midnight when the clocks change.
  for (; tick.getTime() <= to; tick.setMinutes(tick.getMinutes() + step))
    if (tick.getTime() >= from) ticks.push(tick.getTime())
  return ticks
}

/** "14:05", or "27/12" at midnight. */
export function formatTick(time: number): string {
  const date = new Date(time)
  const pad = (value: number) => String(value).padStart(2, '0')
  return date.getHours() === 0 && date.getMinutes() === 0
    ? `${pad(date.getDate())}/${pad(date.getMonth() + 1)}`
    : `${pad(date.getHours())}:${pad(date.getMinutes())}`
}

export type HistoryLine = {
  name: string
  color: string
  points: GapPoint[]
  /** Side of the zero line the fill fades towards; none for a reference. */
  fill?: 'down' | 'up'
  /** A constant such as a capacity: dashed, and left out of the tooltip. */
  reference?: boolean
}

export type HistoryChart = {
  from: number
  to: number
  axis: { min: number; max: number; interval: number }
  /** Text of an axis label and of a tooltip value. */
  format: (value: number) => string
  lines: HistoryLine[]
  /** Room for the axis labels, in pixels. */
  labelWidth: number
  animate: boolean
}

/** Options shared by the history charts of the overview. */
export function historyOption(theme: ChartTheme, chart: HistoryChart): EChartsOption {
  return {
    backgroundColor: 'transparent',
    animation: chart.animate,
    animationDuration: 400,
    animationDurationUpdate: 300,
    tooltip: {
      ...axisTooltip(theme, (value) => (value === null ? '—' : chart.format(value))),
      textStyle: { color: theme.tooltipText, fontSize: 12 },
    },
    grid: { left: chart.labelWidth, right: 10, top: 10, bottom: 26 },
    xAxis: {
      type: 'time',
      // The axis covers the requested range, even where nothing was measured.
      min: chart.from,
      max: chart.to,
      boundaryGap: ['0%', '0%'],
      axisTick: { show: false },
      axisLine: { lineStyle: { color: theme.axis } },
      splitLine: { show: false },
      axisLabel: {
        color: theme.muted,
        fontSize: 12,
        hideOverlap: true,
        customValues: timeTicks(chart.from, chart.to),
        formatter: formatTick,
      },
    },
    yAxis: {
      type: 'value',
      ...chart.axis,
      axisTick: { show: false },
      axisLine: { show: false },
      axisLabel: { color: theme.muted, fontSize: 12, formatter: chart.format },
      splitLine: { lineStyle: { color: theme.grid } },
    },
    series: chart.lines.map((line) => ({
      name: line.name,
      type: 'line' as const,
      smooth: !line.reference,
      showSymbol: false,
      connectNulls: false,
      silent: line.reference,
      data: line.points,
      itemStyle: { color: line.color },
      lineStyle: {
        color: line.color,
        width: line.reference ? 1 : 1.8,
        type: line.reference ? ('dashed' as const) : ('solid' as const),
      },
      areaStyle: line.fill ? areaFade(line.color, line.fill) : undefined,
      tooltip: { show: !line.reference },
    })),
  }
}
