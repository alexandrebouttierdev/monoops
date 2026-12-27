import { useQuery } from '@tanstack/react-query'
import { loadState } from '../../hooks/loadState'
import { listUnits, type UnitInventory } from '../../lib/api/services'
import { collectorStatusLabel, collectorStatusTone } from '../../lib/collectors'
import { formatCount, formatRelativeTime } from '../../lib/format'
import { useRefreshInterval } from '../../lib/refresh'
import { unitsStatusInfo } from '../../lib/services'
import { useDashboardQuery } from './queries'

const shownFailures = 5

function unitSegments({ total, active, failed }: UnitInventory['counts']) {
  const others = Math.max(total - active - failed, 0)
  return [
    {
      key: 'active',
      label: active > 1 ? 'actives' : 'active',
      count: active,
      tone: 'success' as const,
    },
    { key: 'failed', label: 'en échec', count: failed, tone: 'danger' as const },
    {
      key: 'others',
      label: others > 1 ? 'inactives' : 'inactive',
      count: others,
      tone: 'neutral' as const,
    },
  ]
}

/** View model of the systemd units and of the collectors behind the page. */
export function useServicesPanel() {
  const refreshInterval = useRefreshInterval()
  const dashboard = useDashboardQuery()
  const units = useQuery({
    queryKey: ['system', 'units'],
    queryFn: listUnits,
    refetchInterval: refreshInterval || false,
  })
  const inventory = units.data
  const readable = inventory?.status === 'ok'
  const failed = readable ? inventory.counts.failed : 0
  const collectors = dashboard.data?.collectors
  const status = inventory ? unitsStatusInfo(inventory.status) : null
  const age = (at: string | null | undefined) => (at ? formatRelativeTime(at) : 'jamais lu')

  return {
    state: loadState(units),
    /** Null while systemd gives nothing: no bar rather than a bar of zeros. */
    segments: readable ? unitSegments(inventory.counts) : null,
    unreadable: inventory && !readable ? status?.label : null,
    context: readable
      ? failed > 0
        ? `${formatCount(failed)} en échec`
        : 'aucun en échec'
      : undefined,
    timers: readable
      ? `${formatCount(inventory.counts.total)} unités, dont ${formatCount(inventory.counts.activeTimers)} timer${inventory.counts.activeTimers > 1 ? 's' : ''} actif${inventory.counts.activeTimers > 1 ? 's' : ''}`
      : null,
    failures: (readable ? inventory.units : [])
      .filter((unit) => unit.activeState === 'failed')
      .slice(0, shownFailures)
      .map((unit) => ({
        name: unit.name,
        description: unit.description,
        to: `/services?unit=${encodeURIComponent(unit.name)}`,
      })),
    collectors: [
      ...(['system', 'docker'] as const).map((key) => {
        const collector = collectors?.[key]
        return {
          key,
          name: key === 'system' ? 'Système' : 'Docker',
          tone: collector ? collectorStatusTone(collector.status) : ('neutral' as const),
          status: collector ? collectorStatusLabel(collector.status) : 'Inconnu',
          age: age(collector?.lastSuccessAt),
        }
      }),
      {
        key: 'units',
        name: 'Unités systemd',
        tone: status?.tone ?? ('neutral' as const),
        status: status?.label ?? 'Inconnu',
        age: age(inventory?.collectedAt),
      },
    ],
  }
}
