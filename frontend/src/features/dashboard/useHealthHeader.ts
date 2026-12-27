import { useOpenAlerts } from '../../hooks/useOpenAlerts'
import { isUnreachable } from '../../lib/api/client'
import { needsAttention } from '../../lib/containers'
import { formatBits, formatCount, formatDay, formatLoad, formatUptimeShort } from '../../lib/format'
import { overallHealth } from '../../lib/health'
import { interfaceSummary } from '../../lib/host'
import { latestValue } from '../../lib/metrics'
import { useContainersQuery, useCurrentMetricsQuery, useDashboardQuery } from './queries'
import { useResourceGauges } from './useResourceGauges'

export type HealthFact = { label: string; value: string; detail: string }

function alertsFact(open: ReturnType<typeof useOpenAlerts>): HealthFact {
  const label = 'Alertes actives'
  if (!open.known) return { label, value: '—', detail: open.error ? 'liste illisible' : 'lecture…' }
  const count = (severity: string) =>
    open.alerts.filter((alert) => !alert.silenced && alert.severity === severity).length
  const critical = count('critical')
  const warning = count('warning')
  const silenced = open.alerts.length - open.activeCount
  const parts = [
    critical > 0 && `${formatCount(critical)} critique${critical > 1 ? 's' : ''}`,
    warning > 0 && `${formatCount(warning)} avertissement${warning > 1 ? 's' : ''}`,
    silenced > 0 && `${formatCount(silenced)} en silence`,
  ].filter(Boolean)
  return {
    label,
    value: formatCount(open.activeCount),
    detail: parts.join(', ') || 'rien à traiter',
  }
}

/** View model of the overall state, at the top of the overview. */
export function useHealthHeader() {
  const dashboard = useDashboardQuery()
  const current = useCurrentMetricsQuery()
  const containers = useContainersQuery()
  const open = useOpenAlerts()
  const gauges = useResourceGauges()

  const host = dashboard.data?.host
  const samples = current.data?.samples ?? []
  const load = (minutes: 1 | 5 | 15) => formatLoad(latestValue(samples, `cpu.load${minutes}`))
  const link = interfaceSummary(samples).find((iface) => iface.name !== 'lo')
  const bits = (rate: number | null | undefined) => formatBits(rate == null ? null : rate * 8)

  const health = overallHealth({
    unreachable: isUnreachable(dashboard.error) || dashboard.fetchStatus === 'paused',
    failed: dashboard.isError || current.isError,
    systemStatus: dashboard.data?.collectors.system.status,
    dockerStatus: dashboard.data?.collectors.docker.status,
    openAlerts: open.alerts,
    alertsUnknown: open.error !== null,
    problemContainers: (containers.data ?? [])
      .filter(needsAttention)
      .map((container) => container.name),
    // With a rule, its alert speaks, or its silence.
    criticalResources: gauges
      .filter((gauge) => gauge.level === 'critical' && !gauge.thresholds.fromRules)
      .map((gauge) => gauge.title),
  })

  const facts: HealthFact[] = [
    {
      label: 'En marche depuis',
      value: formatUptimeShort(host?.uptimeSeconds),
      detail: host?.bootTime ? `depuis le ${formatDay(host.bootTime)}` : 'démarrage inconnu',
    },
    {
      label: 'Charge 1, 5, 15 min',
      value: load(1),
      detail: `puis ${load(5)} et ${load(15)}`,
    },
    {
      label: link ? `Réseau, ${link.name}` : 'Réseau',
      value: bits(link?.rxRate),
      detail: link ? `entrants, ${bits(link.txRate)} sortants` : 'aucune interface mesurée',
    },
    alertsFact(open),
  ]

  return {
    health,
    facts,
    hostname: host?.hostname || 'hôte local',
    system: `${host?.os.distribution || 'Linux'} ${host?.os.version ?? ''}`.trim(),
    kernel: host?.kernelVersion || null,
  }
}
