import type { Alert } from './api/alerts'

/** What the browser knows of the machine, whatever the page. */
export type HealthInput = {
  /** The Manager no longer answers; the values shown are the last known. */
  unreachable: boolean
  /** The Manager answers with an error; the values are the last known too. */
  failed: boolean
  systemStatus: string | undefined
  dockerStatus: string | undefined
  openAlerts: Alert[]
  /** The list of alerts could not be read: never claim that all is well. */
  alertsUnknown: boolean
  problemContainers: string[]
  /** Resources at a critical level that no alert rule watches. */
  criticalResources: string[]
}

export type HealthTone = 'success' | 'warning' | 'danger' | 'neutral'
/** live: fresh values; stale: old values; offline: no answer; starting: none yet. */
export type HealthRing = 'live' | 'stale' | 'offline' | 'starting'

export type Health = { tone: HealthTone; ring: HealthRing; title: string; detail: string }

const smallNumbers = [
  'zéro',
  'une',
  'deux',
  'trois',
  'quatre',
  'cinq',
  'six',
  'sept',
  'huit',
  'neuf',
]

function countWord(count: number): string {
  const word = smallNumbers[count] ?? String(count)
  return word.charAt(0).toUpperCase() + word.slice(1)
}

/** "Disque presque plein (33), Température élevée et 1 autre règle". */
export function summarizeAlerts(alerts: Alert[], shown = 2): string {
  const counts = new Map<string, number>()
  for (const alert of alerts) counts.set(alert.ruleName, (counts.get(alert.ruleName) ?? 0) + 1)
  const names = Array.from(counts, ([name, count]) => (count > 1 ? `${name} (${count})` : name))
  const rest = names.length - shown
  const head = names.slice(0, shown).join(', ')
  return rest > 0
    ? `${head} et ${rest} autre${rest > 1 ? 's' : ''} règle${rest > 1 ? 's' : ''}`
    : head
}

function plural(count: number, singular: string, many: string): string {
  return `${countWord(count)} ${count > 1 ? many : singular}`
}

/**
 * Overall state of the machine, the first true condition winning. A silenced
 * alert stays listed but no longer drives the light; an informative one never
 * does.
 */
export function overallHealth(input: HealthInput): Health {
  const active = input.openAlerts.filter((alert) => !alert.silenced && alert.severity !== 'info')
  const critical = active.filter((alert) => alert.severity === 'critical')
  const silenced = input.openAlerts.filter((alert) => alert.silenced).length
  const silencedText = silenced > 0 ? ` ${silenced} en silence.` : ''

  if (input.unreachable)
    return {
      tone: 'danger',
      ring: 'offline',
      title: 'Manager injoignable',
      detail: 'Les valeurs affichées sont les dernières reçues.',
    }
  if (input.failed)
    return {
      tone: 'warning',
      ring: 'stale',
      title: 'Actualisation en échec',
      detail: 'Le Manager répond par une erreur. Les valeurs affichées sont les dernières reçues.',
    }
  if (input.systemStatus === undefined || input.systemStatus === 'starting')
    return {
      tone: 'neutral',
      ring: 'starting',
      title: 'Première collecte en cours',
      detail: 'Les premières mesures arrivent dans quelques secondes.',
    }
  if (input.systemStatus === 'unavailable')
    return {
      tone: 'danger',
      ring: 'stale',
      title: 'Mesures interrompues',
      detail: 'La collecte système est en échec. Consultez les journaux du Manager.',
    }
  if (critical.length > 0)
    return {
      tone: 'danger',
      ring: 'live',
      title: plural(critical.length, 'alerte critique', 'alertes critiques'),
      detail: `${summarizeAlerts(critical)}.${silencedText}`,
    }
  if (input.systemStatus !== 'ok')
    return {
      tone: 'warning',
      ring: 'stale',
      title: 'Mesures en retard',
      detail: 'La collecte système a pris du retard. Les valeurs peuvent être anciennes.',
    }
  if (active.length > 0)
    return {
      tone: 'warning',
      ring: 'live',
      title: plural(active.length, 'alerte à traiter', 'alertes à traiter'),
      detail: `${summarizeAlerts(active)}.${silencedText}`,
    }
  if (input.alertsUnknown)
    return {
      tone: 'warning',
      ring: 'live',
      title: 'Alertes illisibles',
      detail: 'La liste des alertes n’a pas pu être lue. Les mesures restent à jour.',
    }
  if (input.dockerStatus === 'unavailable' || input.dockerStatus === 'stale')
    return {
      tone: 'warning',
      ring: 'live',
      title: 'Docker ne répond pas',
      detail: 'Les états des conteneurs affichés sont les derniers connus.',
    }
  if (input.problemContainers.length > 0)
    return {
      tone: 'warning',
      ring: 'live',
      title: plural(
        input.problemContainers.length,
        'conteneur à vérifier',
        'conteneurs à vérifier',
      ).replace(/^Une /, 'Un '),
      detail: `${input.problemContainers.slice(0, 3).join(', ')}${input.problemContainers.length > 3 ? '…' : '.'}`,
    }
  if (input.criticalResources.length > 0)
    return {
      tone: 'warning',
      ring: 'live',
      title: `${input.criticalResources.join(' et ')} à surveiller`,
      detail: 'Niveau critique en ce moment. Aucune alerte n’est ouverte.',
    }
  return {
    tone: 'success',
    ring: 'live',
    title: 'Tout fonctionne',
    detail: `Collectes à jour, aucune alerte à traiter.${silencedText}`,
  }
}

export type Freshness = {
  tone: HealthTone
  label: string
  /** Same thing for a narrow header. */
  short: string
}

/** Age of the data in the page header, from the last successful collection. */
export function freshness(input: {
  unreachable: boolean
  failed: boolean
  status: string | undefined
  lastSuccessAt: string | null | undefined
  paused: boolean
  now: number
}): Freshness {
  const last = input.lastSuccessAt ? Date.parse(input.lastSuccessAt) : Number.NaN
  const age = Number.isFinite(last) ? `, ${formatAge((input.now - last) / 1000)}` : ''
  const say = (tone: HealthTone, label: string, short: string): Freshness => ({
    tone,
    label: `${label}${age}`,
    short: `${short}${age}`,
  })
  if (input.unreachable) return say('danger', 'Manager injoignable', 'Injoignable')
  if (input.status === undefined)
    return input.failed
      ? say('danger', 'Mesures illisibles', 'Illisible')
      : say('neutral', 'Connexion au Manager', 'Connexion')
  if (input.status === 'starting') return say('neutral', 'Première collecte', 'Démarrage')
  if (input.failed) return say('warning', 'Actualisation en échec', 'En échec')
  if (input.status === 'unavailable') return say('danger', 'Collecte en échec', 'En échec')
  if (input.status !== 'ok') return say('warning', 'Mesures en retard', 'En retard')
  if (input.paused) return say('neutral', 'En pause', 'En pause')
  return say('success', 'Données à jour', 'À jour')
}

/** "il y a 4 s", "il y a 3 min", "il y a 2 h". */
export function formatAge(seconds: number): string {
  const total = Math.max(0, Math.round(seconds))
  if (total < 60) return `il y a ${total} s`
  if (total < 3600) return `il y a ${Math.floor(total / 60)} min`
  if (total < 86_400) return `il y a ${Math.floor(total / 3600)} h`
  return `il y a ${Math.floor(total / 86_400)} j`
}
