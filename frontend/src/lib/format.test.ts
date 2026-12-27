import { describe, expect, it } from 'vitest'
import {
  formatBits,
  formatBytes,
  formatDay,
  formatLoad,
  formatMetricValue,
  formatPercent,
  formatRate,
  formatSizeChange,
  formatUptime,
  formatUptimeShort,
} from './format'

describe('format helpers', () => {
  it('formats bytes with French units', () => {
    expect(formatBytes(0)).toBe('0 o')
    expect(formatBytes(1024)).toBe('1 Ko')
    expect(formatBytes(1073741824)).toBe('1 Go')
    expect(formatBytes(null)).toBe('—')
  })

  it('formats rates and percentages', () => {
    expect(formatRate(2048)).toBe('2 Ko/s')
    expect(formatPercent(21.4)).toBe('21,4 %')
    expect(formatPercent(null)).toBe('—')
  })

  it('formats network flows in bits, with decimal multiples', () => {
    expect(formatBits(0)).toBe('0 bit/s')
    expect(formatBits(999)).toBe('999 bit/s')
    expect(formatBits(12_500)).toBe('12,5 Kbit/s')
    expect(formatBits(11_700_000)).toBe('11,7 Mbit/s')
    expect(formatBits(940_000_000)).toBe('940 Mbit/s')
    expect(formatBits(2_500_000_000)).toBe('2,5 Gbit/s')
    expect(formatBits(null)).toBe('—')
  })

  it('formats a load average and a day', () => {
    expect(formatLoad(12.3)).toBe('12,30')
    expect(formatLoad(undefined)).toBe('—')
    expect(formatDay(new Date(2026, 11, 4, 12).toISOString())).toBe('4 déc.')
    expect(formatDay(null)).toBe('—')
  })

  it('signs a change of size and ignores the noise', () => {
    expect(formatSizeChange(2 * 1024 ** 3)).toBe('+2 Go')
    expect(formatSizeChange(-512 * 1024 ** 2)).toBe('−512 Mo')
    expect(formatSizeChange(4096)).toBe('stable')
    expect(formatSizeChange(null)).toBe('—')
  })

  it('formats uptime without inventing values', () => {
    expect(formatUptime(59)).toBe('< 1 min')
    expect(formatUptime(3660)).toBe('1 h 01 min')
    expect(formatUptime(90060)).toBe('1 j 01 h 01 min')
    expect(formatUptime(null)).toBe('—')
    expect(formatUptimeShort(90060)).toBe('1 j 01 h')
    expect(formatUptimeShort(3660)).toBe('1 h 01 min')
    expect(formatUptimeShort(null)).toBe('—')
  })

  it('formats metric values according to their unit', () => {
    expect(formatMetricValue(21.4, 'percent')).toBe('21,4 %')
    expect(formatMetricValue(1536, 'bytes')).toBe('1,5 Ko')
    expect(formatMetricValue(42, 'celsius')).toBe('42 °C')
    expect(formatMetricValue(12.5, 'milliseconds')).toBe('12,5 ms')
    expect(formatMetricValue(3, 'iops')).toBe('3 IOPS')
  })
})
