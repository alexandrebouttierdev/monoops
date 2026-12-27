import { requestJSON } from './client'

export type UpdateCheckFailure = 'unreachable' | 'rate_limited' | 'invalid_release'

export type UpdaterReason =
  | 'disabled'
  | 'development_build'
  | 'not_installed'
  | 'polkit_missing'
  | 'systemd_unavailable'
  | 'container'

export type UpdateStage =
  'starting' | 'download' | 'verify' | 'backup' | 'install' | 'restart' | 'rollback'

export type UpdateFailure =
  | 'interrupted'
  | 'invalid_request'
  | 'release_unreachable'
  | 'version_changed'
  | 'invalid_signature'
  | 'invalid_checksum'
  | 'invalid_archive'
  | 'not_enough_space'
  | 'backup_failed'
  | 'install_failed'
  | 'new_version_unhealthy'

export type Release = {
  version: string
  publishedAt: string
  notes: string
  url: string
  newer: boolean
  major: boolean
  installable: boolean
}

export type UpdateRun = {
  id: string
  from: string | null
  to: string
  state: 'running' | 'succeeded' | 'failed'
  stage: UpdateStage
  failure: UpdateFailure | null
  rollback: 'done' | 'failed' | null
  message: string | null
  startedAt: string
  finishedAt: string | null
}

export type UpdateStatus = {
  currentVersion: string
  checkEnabled: boolean
  checkedAt: string | null
  checkFailure: UpdateCheckFailure | null
  latest: Release | null
  canInstall: boolean
  unavailable: UpdaterReason | null
  run: UpdateRun | null
}

export function getUpdateStatus() {
  return requestJSON<UpdateStatus>('/api/v1/update')
}

export function checkForUpdate() {
  return requestJSON<UpdateStatus>('/api/v1/update/check', { method: 'POST' })
}

/** Installs the confirmed version; a major one needs its number typed again. */
export function requestUpdate(version: string, confirmation: string) {
  return requestJSON<{ requested: boolean; version: string }>('/api/v1/update', {
    method: 'POST',
    body: JSON.stringify({ version, confirmation }),
  })
}
