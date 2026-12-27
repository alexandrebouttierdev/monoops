import { describe, expect, it } from 'vitest'
import type { MetricSample } from './api/monitoring'
import {
  busiestCore,
  filesystemSummary,
  interfaceSummary,
  temperatureSensors,
  usageTone,
  withoutSnapImages,
} from './host'

const at = '2026-11-22T21:00:00Z'
const gb = 1e9

function fs(
  mountpoint: string,
  device: string | undefined,
  total: number,
  used: number,
): MetricSample[] {
  const labels: Record<string, string> = device ? { mountpoint, device } : { mountpoint }
  return [
    { name: 'filesystem.total', value: total, unit: 'bytes', labels, recordedAt: at },
    { name: 'filesystem.used', value: used, unit: 'bytes', labels, recordedAt: at },
    { name: 'filesystem.available', value: total - used, unit: 'bytes', labels, recordedAt: at },
    {
      name: 'filesystem.percent',
      value: (used / total) * 100,
      unit: 'percent',
      labels,
      recordedAt: at,
    },
  ]
}

describe('filesystemSummary', () => {
  it('counts a volume mounted several times only once (btrfs subvolumes)', () => {
    const summary = filesystemSummary([
      ...fs('/', '/dev/nvme0n1p3', 1000 * gb, 50 * gb),
      ...fs('/home', '/dev/nvme0n1p3', 1000 * gb, 50 * gb),
      ...fs('/boot', '/dev/nvme0n1p2', 2 * gb, 1 * gb),
    ])
    expect(summary.entries).toHaveLength(3)
    expect(summary.volumes).toBe(2)
    expect(summary.distinct.map((entry) => entry.mountpoint)).toEqual(['/', '/boot'])
    expect(summary.total).toBe(1002 * gb)
    expect(summary.used).toBe(51 * gb)
  })

  it('falls back to identical sizes when the device label is missing', () => {
    const summary = filesystemSummary([
      ...fs('/', undefined, 1000 * gb, 50 * gb),
      ...fs('/home', undefined, 1000 * gb, 50 * gb),
    ])
    expect(summary.volumes).toBe(1)
    expect(summary.total).toBe(1000 * gb)
  })

  it('keeps distinct volumes of the same size apart when devices differ', () => {
    const summary = filesystemSummary([
      ...fs('/data1', '/dev/sda1', 500 * gb, 10 * gb),
      ...fs('/data2', '/dev/sdb1', 500 * gb, 10 * gb),
    ])
    expect(summary.volumes).toBe(2)
    expect(summary.total).toBe(1000 * gb)
  })
})

describe('interfaceSummary', () => {
  it('keeps errors and drops separate', () => {
    const labels = { interface: 'wlan0' }
    const [wlan] = interfaceSummary([
      { name: 'network.rx_bytes', value: 10, unit: 'bytes', labels, recordedAt: at },
      { name: 'network.errors', value: 0, unit: 'count', labels, recordedAt: at },
      { name: 'network.drops', value: 24837, unit: 'count', labels, recordedAt: at },
    ])
    expect(wlan.errors).toBe(0)
    expect(wlan.drops).toBe(24837)
  })
})

describe('usageTone', () => {
  it('turns warning above 80 % and danger above 90 %', () => {
    expect(usageTone(null)).toBe('success')
    expect(usageTone(80)).toBe('success')
    expect(usageTone(85)).toBe('warning')
    expect(usageTone(95)).toBe('danger')
  })
})

describe('withoutSnapImages', () => {
  it('leaves Snap images out of the storage and counts them', () => {
    const { samples, ignored } = withoutSnapImages([
      ...fs('/', '/dev/nvme0n1p2', 1000 * gb, 250 * gb),
      ...fs('/snap/bare/5', '/dev/loop0', 1, 1),
      ...fs('/var/lib/snapd/snap/core/1', '/dev/loop1', 1, 1),
    ])
    expect(ignored).toBe(2)
    expect(filesystemSummary(samples)).toMatchObject({ volumes: 1, percent: 25 })
  })

  it('keeps an image the user mounted, and what lives under /snap on a disk', () => {
    const samples = [
      ...fs('/mnt/iso', '/dev/loop2', 10 * gb, 10 * gb),
      ...fs('/snap/data', '/dev/sdb1', 10 * gb, 1 * gb),
    ]
    expect(withoutSnapImages(samples)).toEqual({ samples, ignored: 0 })
  })
})

describe('sensors and cores', () => {
  const sample = (name: string, value: number, labels: Record<string, string>): MetricSample => ({
    name,
    value,
    unit: '',
    labels,
    recordedAt: at,
  })

  it('sorts the sensors, hottest first', () => {
    const samples = [
      sample('temperature.celsius', 30, { sensor: 'BAT0' }),
      sample('temperature.celsius', 61, { sensor: 'coretemp' }),
    ]
    expect(temperatureSensors(samples).map((sensor) => sensor.name)).toEqual(['coretemp', 'BAT0'])
    expect(temperatureSensors([])).toEqual([])
  })

  it('finds the busiest core without the overall series', () => {
    const samples = [
      sample('cpu.percent', 99, { core: 'all' }),
      sample('cpu.percent', 12, { core: '0' }),
      sample('cpu.percent', 48, { core: '3' }),
    ]
    expect(busiestCore(samples)).toEqual({ core: '3', percent: 48 })
    expect(busiestCore(samples.slice(0, 1))).toBeNull()
  })
})
