import { describe, expect, it } from 'vitest'
import type { AlertRule } from '../../lib/api/alerts'
import type { FilesystemEntry } from '../../lib/host'
import { fullestVolume, volumeLevel } from './volumes'

function volume(mountpoint: string, percent: number | null): FilesystemEntry {
  return { mountpoint, device: null, percent, used: percent ?? 0, total: 100, available: 0 }
}

function diskRule(threshold: number, labels?: Record<string, string>): AlertRule {
  return {
    id: `rule-${threshold}`,
    name: 'Disque presque plein',
    type: 'host_metric',
    severity: 'warning',
    enabled: true,
    default: false,
    params: { metric: 'filesystem.percent', operator: '>', threshold, labels, forSeconds: 300 },
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
  }
}

describe('volumeLevel', () => {
  it('uses the alert rules that cover the volume', () => {
    const rules = [diskRule(60, { mountpoint: '/data' })]
    expect(volumeLevel(volume('/data', 65), rules).level).toBe('high')
    expect(volumeLevel(volume('/', 65), rules).level).toBe('normal')
  })

  it('gives no level to a volume without measure', () => {
    expect(volumeLevel(volume('/', null), []).level).toBeNull()
  })
})

describe('fullestVolume', () => {
  it('puts the worst level before the highest percentage', () => {
    const rules = [diskRule(50, { mountpoint: '/small' })]
    const entries = [volume('/', 70), volume('/small', 55), volume('/unread', null)]
    expect(fullestVolume(entries, rules)?.mountpoint).toBe('/small')
    expect(fullestVolume(entries, [])?.mountpoint).toBe('/')
  })

  it('has nothing to say without volume', () => {
    expect(fullestVolume([], [])).toBeNull()
  })
})
