import type { StatusTone } from '../../components/ui/StatusDot'
import { loadState } from '../../hooks/loadState'
import type { ContainerInfo } from '../../lib/api/monitoring'
import {
  byAttention,
  containerHealth,
  containerStateCounts,
  containerStateDetail,
  containerStateLabel,
  containerStateTone,
  imageTag,
  isRunning,
  needsAttention,
} from '../../lib/containers'
import { formatCount, formatRelativeTime, formatUptimeShort } from '../../lib/format'
import { useContainersQuery, useDashboardQuery } from './queries'

const shownContainers = 8

function toRow(container: ContainerInfo) {
  const image = imageTag(container.image)
  const unhealthy = containerHealth(container.status) === 'unhealthy'
  const tone: StatusTone = unhealthy ? 'warning' : containerStateTone(container.state)
  return {
    id: container.id,
    to: `/containers/${encodeURIComponent(container.id)}`,
    name: container.name,
    image: `${image.repository}:${image.tag}`,
    state: containerStateLabel(container.state),
    /** Health check or exit code, when Docker gives one. */
    detail: containerStateDetail(container),
    tone,
    attention: needsAttention(container),
    uptime: isRunning(container.state) ? formatUptimeShort(container.uptimeSeconds) : '—',
    restarts: `${formatCount(container.restartCount)} redémarrage${container.restartCount > 1 ? 's' : ''}`,
  }
}

/** View model of the Docker containers: how they split by state, then each one. */
export function useContainersPanel() {
  const dashboard = useDashboardQuery()
  const query = useContainersQuery()
  const containers = query.data ?? []
  const collector = dashboard.data?.collectors.docker
  const silent = collector?.status === 'stale' || collector?.status === 'unavailable'
  const attention = containers.filter(needsAttention).length

  return {
    state: loadState(query),
    known: query.data !== undefined,
    starting: collector?.status === 'starting',
    /** Docker no longer answers: the states shown are the last known. */
    outdated: silent
      ? collector.lastSuccessAt
        ? `Docker ne répond pas. États connus ${formatRelativeTime(collector.lastSuccessAt)}.`
        : 'Docker ne répond pas et n’a encore donné aucun état.'
      : null,
    segments: containerStateCounts(containers).map(({ state, ...segment }) => ({
      ...segment,
      key: state,
    })),
    context: query.data
      ? `${formatCount(containers.length)} conteneur${containers.length > 1 ? 's' : ''}${attention > 0 ? `, ${formatCount(attention)} à vérifier` : ''}`
      : undefined,
    rows: byAttention(containers).slice(0, shownContainers).map(toRow),
    hidden: Math.max(containers.length - shownContainers, 0),
  }
}
