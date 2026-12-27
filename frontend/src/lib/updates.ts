import type { UpdateRun, UpdateStage, UpdateStatus, UpdaterReason } from './api/updates'

/** Installs or updates MonoOps by hand (README.md). */
export const installCommand =
  'curl -fsSL https://raw.githubusercontent.com/alexandrebouttierdev/monoops/main/install.sh | sudo bash'

/** Replaces the image of a Docker installation (deployments/docker). */
export const composeUpdateCommand = 'docker compose pull && docker compose up -d'

/** Numeric order of two MAJOR.MINOR.PATCH versions; 0 when one is not a version. */
export function compareVersions(a: string, b: string): number {
  const pattern = /^(\d+)\.(\d+)\.(\d+)$/
  const left = pattern.exec(a)
  const right = pattern.exec(b)
  if (!left || !right) return 0
  for (let part = 1; part <= 3; part++) {
    const difference = Number(left[part]) - Number(right[part])
    if (difference !== 0) return difference
  }
  return 0
}

export type VersionSummary = { tone: 'success' | 'info' | 'neutral'; label: string }

/** One line about the installed version; never "up to date" without proof. */
export function versionSummary(status: UpdateStatus): VersionSummary {
  if (status.latest?.newer) {
    return { tone: 'info', label: `Version ${status.latest.version} disponible` }
  }
  if (status.unavailable === 'development_build') {
    return { tone: 'neutral', label: 'Version de développement' }
  }
  if (status.latest) return { tone: 'success', label: 'À jour' }
  return { tone: 'neutral', label: 'Pas encore vérifiée' }
}

const checkFailures: Record<NonNullable<UpdateStatus['checkFailure']>, string> = {
  unreachable: "GitHub n'a pas répondu : la dernière version publiée n'a pas pu être lue.",
  rate_limited: 'GitHub limite les demandes de cette adresse. Réessayez dans une heure.',
  invalid_release: 'La dernière release publiée est incomplète ou illisible.',
}

export function checkFailureText(status: UpdateStatus): string | null {
  return status.checkFailure ? checkFailures[status.checkFailure] : null
}

export type UpdateObstacle = {
  text: string
  /** The command that solves it, if any. */
  command: string | null
}

const obstacles: Record<UpdaterReason, UpdateObstacle> = {
  disabled: {
    text: "L'installation depuis l'interface est désactivée dans la configuration du Manager (self_update_enabled). Pour mettre à jour à la main, lancez cette commande sur la machine :",
    command: installCommand,
  },
  development_build: {
    text: "Cette version a été compilée localement : elle ne se met pas à jour depuis l'interface.",
    command: null,
  },
  not_installed: {
    text: "Cette installation date d'avant la mise à jour depuis l'interface. Lancez une dernière fois la commande d'installation sur la machine ; vos données et votre configuration sont conservées :",
    command: installCommand,
  },
  polkit_missing: {
    text: "polkit n'est pas installé sur la machine : le Manager ne peut pas lancer la mise à jour. Installez le paquet polkitd, ou mettez à jour à la main avec cette commande :",
    command: installCommand,
  },
  systemd_unavailable: {
    text: "systemd n'est pas joignable : la mise à jour ne peut pas être lancée depuis l'interface.",
    command: null,
  },
  container: {
    text: 'MonoOps est installé avec Docker : son image se remplace depuis la machine. Dans le dossier de compose.yaml, lancez :',
    command: composeUpdateCommand,
  },
}

/** What prevents installing the latest release from the interface. */
export function updateObstacle(status: UpdateStatus): UpdateObstacle | null {
  if (!status.latest?.newer) return null
  if (status.unavailable) return obstacles[status.unavailable]
  if (!status.latest.installable) {
    return {
      text: "Cette release n'est pas signée ou n'a pas d'archive pour cette machine : elle ne peut pas être installée depuis l'interface.",
      command: null,
    }
  }
  return null
}

export type NoteLine = { kind: 'heading' | 'item' | 'text'; text: string }

/**
 * Release notes: titles and lists of the Markdown written by
 * scripts/release/notes.sh, the rest as plain text. The first title repeats
 * the version, and the last section explains the manual installation: both
 * are left out.
 */
export function noteLines(notes: string): NoteLine[] {
  const lines: NoteLine[] = []
  let paragraph = false
  for (const raw of notes.split('\n')) {
    const line = raw.trim()
    const heading = /^#{3,6} (.+)$/.exec(line)
    const item = /^[-*] (.+)$/.exec(line)
    if (heading?.[1] === 'Installation') break
    if (heading) lines.push({ kind: 'heading', text: heading[1] })
    else if (item) lines.push({ kind: 'item', text: item[1] })
    else if (line !== '' && !/^#{1,2} /.test(line)) {
      if (paragraph) lines[lines.length - 1].text += ` ${line}`
      else lines.push({ kind: 'text', text: line })
      paragraph = true
      continue
    }
    paragraph = false
  }
  return lines
}

const stages: Array<{ stage: UpdateStage; label: string }> = [
  { stage: 'download', label: 'Téléchargement' },
  { stage: 'verify', label: 'Vérification de la signature' },
  { stage: 'backup', label: 'Copie de la version actuelle et de la base' },
  { stage: 'install', label: 'Installation' },
  { stage: 'restart', label: 'Redémarrage et contrôle' },
]

export type UpdateStep = { label: string; state: 'done' | 'current' | 'pending' }

/** Steps of a running update; the rollback replaces what was left to do. */
export function updateSteps(run: UpdateRun): UpdateStep[] {
  if (run.stage === 'rollback') {
    return [{ label: `Retour à la version ${run.from ?? 'précédente'}`, state: 'current' }]
  }
  const current = stages.findIndex((step) => step.stage === run.stage)
  return stages.map((step, index) => ({
    label: step.label,
    state: index < current ? 'done' : index === Math.max(current, 0) ? 'current' : 'pending',
  }))
}

const failures: Record<NonNullable<UpdateRun['failure']>, string> = {
  interrupted: 'La mise à jour a été interrompue.',
  invalid_request: "La demande n'était plus valable pour la version installée.",
  release_unreachable: "La release n'a pas pu être téléchargée depuis GitHub.",
  version_changed:
    'Une version plus récente a été publiée entre-temps. Vérifiez à nouveau, puis relancez.',
  invalid_signature: "La signature de la release n'est pas valable : rien n'a été installé.",
  invalid_checksum: "Le fichier téléchargé ne correspond pas à la release : rien n'a été installé.",
  invalid_archive: "L'archive de la release est incomplète ou inattendue : rien n'a été installé.",
  not_enough_space: "Il n'y a pas assez d'espace libre dans /var/lib pour copier la base.",
  backup_failed: "La version actuelle n'a pas pu être copiée : rien n'a été installé.",
  install_failed: "L'installation a échoué.",
  new_version_unhealthy: "La nouvelle version n'a pas démarré correctement.",
}

export type UpdateOutcome = {
  tone: 'success' | 'warning' | 'danger'
  title: string
  detail: string | null
  /** Technical message of monoops-updater, in English. */
  technical: string | null
}

/** Result of the last update; null once it no longer matters. */
export function updateOutcome(status: UpdateStatus): UpdateOutcome | null {
  const { run, currentVersion } = status
  if (!run || run.state === 'running') return null
  if (run.state === 'succeeded') {
    if (run.to !== currentVersion || status.latest?.newer) return null
    return {
      tone: 'success',
      title: `MonoOps ${run.to} est installé`,
      detail: run.from ? `Mis à jour depuis la version ${run.from}.` : null,
      technical: null,
    }
  }
  // Installed by hand since.
  if (run.to === currentVersion || compareVersions(currentVersion, run.to) > 0) return null
  const cause = run.failure ? failures[run.failure] : 'La mise à jour a échoué.'
  const previous = run.from ?? 'précédente'
  const common = {
    title: `La mise à jour vers ${run.to} a échoué`,
    technical: run.message,
  }
  if (run.rollback === 'done') {
    return {
      ...common,
      tone: 'warning',
      detail: `${cause} La version ${previous} et sa base ont été rétablies.`,
    }
  }
  if (run.rollback === 'failed') {
    return {
      ...common,
      tone: 'danger',
      detail: `${cause} Le retour à la version ${previous} n'a pas abouti : consultez « journalctl -u monoops-update » sur la machine. Une copie reste dans /var/lib/monoops-update/previous.`,
    }
  }
  return { ...common, tone: 'warning', detail: cause }
}

export type UpdateNotice =
  | { kind: 'running'; label: string }
  | { kind: 'available'; label: string }
  | { kind: 'reload'; label: string }

/** Signal at the bottom of the navigation, on every page. */
export function updateNotice(
  status: UpdateStatus | undefined,
  interfaceVersion: string,
  canManage: boolean,
): UpdateNotice | null {
  if (!status) return null
  if (status.run?.state === 'running') return { kind: 'running', label: 'Mise à jour en cours…' }
  // The page was loaded before the update: its files no longer exist.
  if (compareVersions(status.currentVersion, interfaceVersion) !== 0) {
    return { kind: 'reload', label: `Recharger pour la version ${status.currentVersion}` }
  }
  if (canManage && status.latest?.newer) {
    return { kind: 'available', label: `Mise à jour ${status.latest.version} disponible` }
  }
  return null
}
