import { describe, expect, it } from 'vitest'
import { buildChartOption } from '../features/containers/useContainerDetailPage'
import { axisFormatter } from '../features/metrics/useMetricsPage'
import {
  axisTooltip,
  breakGaps,
  capacityScale,
  flowScale,
  formatTick,
  formatTooltipTime,
  historyOption,
  timeAxis,
  timePoints,
  timeTicks,
  tooltipValue,
  withAlpha,
} from './charts'
import { formatPercent } from './format'

const theme = {
  text: 't',
  muted: 'm',
  grid: 'g',
  axis: 'a',
  tooltipBackground: 'tb',
  tooltipBorder: 'tbo',
  tooltipText: 'tt',
  cpu: 'c',
  ram: 'r',
  net: 'n',
  accent: 'ac',
  danger: 'd',
  warning: 'w',
}

type AxisPointerFormatter = (params: { value: unknown }) => string
type ValueFormatter = (value: unknown, dataIndex: number) => string

describe('chart helpers', () => {
  it('formats the tooltip header as a local French date and time', () => {
    // Local constructor: the expected text does not depend on the time zone.
    const local = new Date(2026, 10, 25, 20, 25, 37, 402)
    expect(formatTooltipTime(local)).toBe('25/11/2026 20:25:37')
    expect(formatTooltipTime(local.getTime())).toBe('25/11/2026 20:25:37')
    expect(formatTooltipTime(local.toISOString())).toBe('25/11/2026 20:25:37')
    expect(formatTooltipTime('not a date')).toBe('—')
  })

  it('turns samples into sorted time points', () => {
    expect(
      timePoints([
        { recordedAt: '2026-11-25T19:26:00Z', value: 2 },
        { recordedAt: 'invalid', value: 9 },
        { recordedAt: '2026-11-25T19:25:37.402472579Z', value: 1 },
      ]),
    ).toEqual([
      [Date.parse('2026-11-25T19:25:37.402Z'), 1],
      [Date.parse('2026-11-25T19:26:00Z'), 2],
    ])
  })

  it('reads the value of a tooltip row, bare or as a time point', () => {
    expect(tooltipValue(7.3310659898477155)).toBe(7.3310659898477155)
    expect(tooltipValue([1_764_098_737_402, 2.48])).toBe(2.48)
    expect(tooltipValue(null)).toBeNull()
    expect(tooltipValue('-')).toBeNull()
  })

  it('formats the tooltip header and values instead of the raw data', () => {
    const tooltip = axisTooltip(theme, (value) => formatPercent(value))
    const axisPointer = tooltip.axisPointer as { label: { formatter: AxisPointerFormatter } }
    const valueFormatter = tooltip.valueFormatter as ValueFormatter
    const local = new Date(2026, 10, 25, 20, 25, 37)

    expect(axisPointer.label.formatter({ value: local.getTime() })).toBe('25/11/2026 20:25:37')
    expect(axisPointer.label.formatter({ value: local.toISOString() })).toBe('25/11/2026 20:25:37')
    expect(valueFormatter(7.3310659898477155, 0)).toBe('7,3 %')
    expect(valueFormatter([local.getTime(), 2.480022022779614], 0)).toBe('2,5 %')
    expect(valueFormatter(null, 0)).toBe('—')
  })

  it('uses a time axis whose labels never repeat the same minute', () => {
    const axis = timeAxis(theme) as { type: string; axisLabel: { formatter: object } }
    expect(axis.type).toBe('time')
    expect(axis.axisLabel.formatter).toMatchObject({
      hour: '{HH}:{mm}',
      minute: '{HH}:{mm}',
      second: '{HH}:{mm}:{ss}',
      day: '{dd}/{MM}',
    })
  })

  it('plots container samples at their real time', () => {
    const option = buildChartOption(
      [
        {
          name: 'cpu.percent',
          recordedAt: '2026-11-25T19:25:47Z',
          value: 5,
          unit: 'percent',
          labels: {},
        },
      ],
      [{ recordedAt: '2026-11-25T19:25:37Z', value: 2 }],
      theme,
    )
    const series = option.series as { name: string; data: unknown }[]
    expect((option.xAxis as { type: string }).type).toBe('time')
    expect(series.map((item) => item.data)).toEqual([
      [[Date.parse('2026-11-25T19:25:47Z'), 5]],
      [[Date.parse('2026-11-25T19:25:37Z'), 2]],
    ])
  })

  it('formats the metrics y-axis ticks with French decimals', () => {
    expect(axisFormatter('percent')(0.5)).toBe('0,5 %')
    expect(axisFormatter('celsius')(42.25)).toBe('42,25 °C')
    expect(axisFormatter('count')(12000)).toBe('12\u202f000')
  })
})

describe('breakGaps', () => {
  it('breaks the line where the collection stopped', () => {
    const points: Array<[number, number]> = [
      [0, 1],
      [10, 2],
      [20, 3],
      [100, 4],
      [110, 5],
    ]
    expect(breakGaps(points)).toEqual([
      [0, 1],
      [10, 2],
      [20, 3],
      [30, null],
      [100, 4],
      [110, 5],
    ])
  })

  it('leaves regular and very short series alone', () => {
    const late: Array<[number, number]> = [
      [0, 1],
      [10, 1],
      [35, 1],
    ]
    expect(breakGaps(late)).toEqual(late)
    expect(breakGaps([[0, 1]])).toEqual([[0, 1]])
  })
})

describe('timeTicks', () => {
  // Local dates: the expected text does not depend on the time zone.
  const at = (day: number, hour: number, minute: number) =>
    new Date(2026, 10, day, hour, minute, 20).getTime()
  const labels = (from: number, to: number) => timeTicks(from, to).map(formatTick)

  it('gives a few evenly spaced round times', () => {
    expect(labels(at(25, 13, 24), at(25, 14, 24))).toEqual([
      '13:30',
      '13:40',
      '13:50',
      '14:00',
      '14:10',
      '14:20',
    ])
    expect(labels(at(25, 14, 9), at(25, 14, 24))).toEqual(['14:10', '14:15', '14:20'])
  })

  it('writes the date at midnight', () => {
    expect(labels(at(24, 14, 24), at(25, 14, 24))).toEqual([
      '16:00',
      '20:00',
      '25/11',
      '04:00',
      '08:00',
      '12:00',
    ])
    expect(labels(at(18, 14, 24), at(25, 14, 24))).toHaveLength(7)
  })
})

describe('chart scales and colours', () => {
  it('rounds a capacity axis to about four steps above the total', () => {
    const gib = 1024 ** 3
    expect(capacityScale(15.2 * gib)).toEqual({ interval: 4 * gib, max: 16 * gib })
    expect(capacityScale(64 * gib)).toEqual({ interval: 16 * gib, max: 64 * gib })
  })

  it('gives a flow a round axis on both sides of zero', () => {
    expect(flowScale(32e6, 9e6)).toEqual({ interval: 20e6, max: 40e6, min: -20e6 })
    expect(flowScale(0, 0)).toEqual({ interval: 500, max: 500, min: -500 })
  })

  it('covers the requested range and leaves a reference out of the tooltip', () => {
    const option = historyOption(theme, {
      from: 0,
      to: 3_600_000,
      axis: { min: 0, max: 100, interval: 25 },
      format: (value) => `${value} %`,
      labelWidth: 48,
      animate: false,
      lines: [
        { name: 'CPU', color: '#78a9ff', points: [[1_800_000, 12]], fill: 'down' },
        { name: 'Total', color: '#8f8f87', points: [[0, 100]], reference: true },
      ],
    })
    expect(option).toMatchObject({
      animation: false,
      xAxis: { min: 0, max: 3_600_000 },
      yAxis: { min: 0, max: 100, interval: 25 },
      series: [
        { name: 'CPU', tooltip: { show: true } },
        { name: 'Total', tooltip: { show: false }, lineStyle: { type: 'dashed' } },
      ],
    })
  })

  it('gives the canvas a colour with an opacity', () => {
    expect(withAlpha('#78a9ff', 0.24)).toBe('rgba(120, 169, 255, 0.24)')
  })
})
