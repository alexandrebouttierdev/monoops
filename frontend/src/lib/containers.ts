export type ContainerStateTone = 'success' | 'warning' | 'danger' | 'neutral' | 'accent'

export function containerStateTone(state: string | null | undefined): ContainerStateTone {
  switch (state) {
    case 'running':
      return 'success'
    case 'restarting':
    case 'paused':
      return 'warning'
    case 'dead':
      return 'danger'
    case 'exited':
    case 'created':
      return 'neutral'
    default:
      return 'neutral'
  }
}

export function containerStateLabel(state: string | null | undefined): string {
  switch (state) {
    case 'running':
      return 'En ligne'
    case 'exited':
      return 'Arrêté'
    case 'created':
      return 'Créé'
    case 'restarting':
      return 'Redémarrage'
    case 'paused':
      return 'En pause'
    case 'dead':
      return 'Hors service'
    case 'removing':
      return 'Suppression'
    default:
      return state || 'Inconnu'
  }
}

export function isRunning(state: string | null | undefined): boolean {
  return state === 'running'
}

export function isStopped(state: string | null | undefined): boolean {
  return state === 'exited' || state === 'created'
}

export function isErrorState(state: string | null | undefined): boolean {
  return state === 'restarting' || state === 'dead' || state === 'paused'
}

/** Result of the image's health check, read from Docker's status text. */
export type ContainerHealth = 'healthy' | 'unhealthy' | 'starting'

export function containerHealth(status: string | null | undefined): ContainerHealth | null {
  if (!status) return null
  if (status.includes('(healthy)')) return 'healthy'
  if (status.includes('(unhealthy)')) return 'unhealthy'
  return status.includes('(health: starting)') ? 'starting' : null
}

/** Exit code of a stopped container, from "Exited (1) 2 days ago". */
export function exitCode(status: string | null | undefined): number | null {
  const match = /^Exited \((\d+)\)/.exec(status ?? '')
  return match ? Number(match[1]) : null
}

type ObservedContainer = { name: string; state: string; status: string }

/** A state that needs a look: unstable, or running with a failing check. */
export function needsAttention(container: Pick<ObservedContainer, 'state' | 'status'>): boolean {
  return isErrorState(container.state) || containerHealth(container.status) === 'unhealthy'
}

/** What the state alone does not say: health check or exit code. */
export function containerStateDetail(container: Pick<ObservedContainer, 'state' | 'status'>) {
  const health = containerHealth(container.status)
  if (isRunning(container.state) && health)
    return {
      healthy: 'contrôle de santé réussi',
      unhealthy: 'contrôle de santé en échec',
      starting: 'contrôle de santé en cours',
    }[health]
  const code = exitCode(container.status)
  return code === null ? null : `code de sortie ${code}`
}

const stateOrder = ['running', 'restarting', 'paused', 'dead', 'removing', 'created', 'exited']

const countLabels: Record<string, [string, string]> = {
  running: ['en ligne', 'en ligne'],
  restarting: ['en redémarrage', 'en redémarrage'],
  paused: ['en pause', 'en pause'],
  dead: ['hors service', 'hors service'],
  removing: ['en suppression', 'en suppression'],
  created: ['créé, jamais démarré', 'créés, jamais démarrés'],
  exited: ['arrêté', 'arrêtés'],
}

/** Containers per state, in a fixed order, without the empty states. */
export function containerStateCounts(containers: Array<Pick<ObservedContainer, 'state'>>) {
  const counts = new Map<string, number>()
  for (const { state } of containers) counts.set(state, (counts.get(state) ?? 0) + 1)
  const rank = (state: string) => {
    const index = stateOrder.indexOf(state)
    return index === -1 ? stateOrder.length : index
  }
  return Array.from(counts, ([state, count]) => ({
    state,
    count,
    label: countLabels[state]?.[count > 1 ? 1 : 0] ?? containerStateLabel(state),
    tone: containerStateTone(state),
  })).sort((left, right) => rank(left.state) - rank(right.state))
}

/** Containers to check first, then running, then stopped; by name in each. */
export function byAttention<T extends ObservedContainer>(containers: T[]): T[] {
  const rank = (container: T) =>
    needsAttention(container) ? 0 : isRunning(container.state) ? 1 : 2
  return [...containers].sort(
    (left, right) => rank(left) - rank(right) || left.name.localeCompare(right.name),
  )
}

type RecordValue = Record<string, unknown>

function field(record: RecordValue, ...keys: string[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined && record[key] !== null) return record[key]
  }
  return undefined
}

export function formatPorts(ports: Array<Record<string, unknown>>): string[] {
  return ports.map((port) => {
    const privatePort = field(port, 'privatePort', 'PrivatePort')
    const publicPort = field(port, 'publicPort', 'PublicPort')
    const type = field(port, 'type', 'Type') ?? 'tcp'
    const ip = field(port, 'ip', 'IP')
    const target = privatePort ? `${String(privatePort)}/${String(type)}` : String(type)
    if (!publicPort) return target
    const host = ip ? `${String(ip)}:${String(publicPort)}` : String(publicPort)
    return `${host} → ${target}`
  })
}

export function mountField(
  mount: Record<string, unknown>,
  key: 'type' | 'source' | 'destination' | 'rw',
): string {
  const value = field(mount, key, key.charAt(0).toUpperCase() + key.slice(1))
  if (typeof value === 'boolean') return value ? 'Lecture/écriture' : 'Lecture seule'
  return value == null ? '' : String(value)
}

export function shortId(value: string | null | undefined, length = 12): string {
  if (!value) return '—'
  return value.length > length ? value.slice(0, length) : value
}

export function imageTag(image: string): { repository: string; tag: string } {
  const withoutDigest = image.split('@')[0]
  const separator = withoutDigest.lastIndexOf(':')
  const slash = withoutDigest.lastIndexOf('/')
  if (separator > slash) {
    return {
      repository: withoutDigest.slice(0, separator),
      tag: withoutDigest.slice(separator + 1),
    }
  }
  return { repository: withoutDigest, tag: 'latest' }
}

export type ContainerStateFilter = 'all' | 'running' | 'stopped' | 'error'
export type ContainerSortOrder = 'name' | 'state' | 'uptime' | 'restarts'

type SearchableContainer = {
  name: string
  image: string
  dockerId: string
  status: string
  state: string
  networks: string[]
  ports: Array<Record<string, unknown>>
}

/** Case-insensitive search over name, image, ID, state, networks and ports. */
export function matchesContainerSearch(container: SearchableContainer, search: string): boolean {
  if (!search) return true
  const haystack = [
    container.name,
    container.image,
    container.dockerId,
    container.status,
    container.state,
    ...container.networks,
    ...formatPorts(container.ports),
  ]
    .join(' ')
    .toLowerCase()
  return haystack.includes(search.toLowerCase())
}

export function matchesStateFilter(state: string, filter: ContainerStateFilter): boolean {
  if (filter === 'running') return isRunning(state)
  if (filter === 'stopped') return isStopped(state)
  if (filter === 'error') return isErrorState(state)
  return true
}

/** Sorted copy; ties are broken by name. */
export function sortContainers<
  T extends { name: string; state: string; uptimeSeconds: number | null; restartCount: number },
>(containers: T[], order: ContainerSortOrder): T[] {
  return [...containers].sort((left, right) => {
    switch (order) {
      case 'state':
        return left.state.localeCompare(right.state) || left.name.localeCompare(right.name)
      case 'uptime':
        return (right.uptimeSeconds ?? -1) - (left.uptimeSeconds ?? -1)
      case 'restarts':
        return right.restartCount - left.restartCount || left.name.localeCompare(right.name)
      default:
        return left.name.localeCompare(right.name)
    }
  })
}
