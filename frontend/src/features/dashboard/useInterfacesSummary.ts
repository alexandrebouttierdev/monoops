import { formatBytes, formatCount } from '../../lib/format'
import { interfaceSummary } from '../../lib/host'
import { useCurrentMetricsQuery } from './queries'

const shownInterfaces = 4

/** View model of the traffic counters since the machine started. */
export function useInterfacesSummary() {
  const current = useCurrentMetricsQuery()
  const interfaces = interfaceSummary(current.data?.samples ?? []).filter(
    (entry) => entry.name !== 'lo',
  )
  return {
    interfaces: interfaces.slice(0, shownInterfaces).map((entry) => ({
      name: entry.name,
      total: `${formatBytes(entry.rx)} reçus, ${formatBytes(entry.tx)} envoyés`,
      faults: `${formatCount(entry.errors)} erreur${entry.errors > 1 ? 's' : ''}, ${formatCount(entry.drops)} perte${entry.drops > 1 ? 's' : ''}`,
      faulty: entry.errors > 0,
    })),
    hidden: Math.max(interfaces.length - shownInterfaces, 0),
  }
}
