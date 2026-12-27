import type { AlertRule } from '../../lib/api/alerts'
import {
  defaultPercentThresholds,
  gaugeLevel,
  ruleThresholds,
  type GaugeLevel,
  type GaugeThresholds,
} from '../../lib/gauge'
import type { FilesystemEntry } from '../../lib/host'

export type VolumeLevel = FilesystemEntry & {
  level: GaugeLevel | null
  thresholds: GaugeThresholds
}

/** A volume with the level its own alert rules give it. */
export function volumeLevel(entry: FilesystemEntry, rules: AlertRule[]): VolumeLevel {
  const scope = {
    mountpoint: entry.mountpoint,
    ...(entry.device === null ? {} : { device: entry.device }),
  }
  const thresholds =
    ruleThresholds(rules, 'filesystem.percent', { scope }) ?? defaultPercentThresholds
  return { ...entry, thresholds, level: gaugeLevel(entry.percent, thresholds) }
}

const ranks: Record<GaugeLevel, number> = { normal: 0, high: 1, critical: 2 }

/** The volume to watch: the worst level first, then the fullest. */
export function fullestVolume(entries: FilesystemEntry[], rules: AlertRule[]): VolumeLevel | null {
  const rank = (volume: VolumeLevel) => (volume.level ? ranks[volume.level] : -1)
  return (
    entries
      .map((entry) => volumeLevel(entry, rules))
      .sort((left, right) => rank(right) - rank(left) || (right.percent ?? 0) - (left.percent ?? 0))
      .at(0) ?? null
  )
}
