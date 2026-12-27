import { describe, expect, it } from 'vitest'
import type { Release, UpdateRun, UpdateStatus } from './api/updates'
import {
  checkFailureText,
  compareVersions,
  installCommand,
  noteLines,
  updateNotice,
  updateObstacle,
  updateOutcome,
  updateSteps,
  versionSummary,
} from './updates'

const release: Release = {
  version: '3.3.0',
  publishedAt: '2026-12-20T10:00:00Z',
  notes: '',
  url: 'https://github.com/alexandrebouttierdev/monoops/releases/tag/v3.3.0',
  newer: true,
  major: false,
  installable: true,
}

const run: UpdateRun = {
  id: 'a',
  from: '3.2.4',
  to: '3.3.0',
  state: 'running',
  stage: 'verify',
  failure: null,
  rollback: null,
  message: null,
  startedAt: '2026-12-27T10:00:00Z',
  finishedAt: null,
}

function status(changes: Partial<UpdateStatus> = {}): UpdateStatus {
  return {
    currentVersion: '3.2.4',
    checkEnabled: true,
    checkedAt: '2026-12-27T09:00:00Z',
    checkFailure: null,
    latest: release,
    canInstall: true,
    unavailable: null,
    run: null,
    ...changes,
  }
}

describe('compareVersions', () => {
  it('compares numbers, not text', () => {
    expect(compareVersions('3.10.0', '3.9.9')).toBeGreaterThan(0)
    expect(compareVersions('2.9.9', '3.0.0')).toBeLessThan(0)
    expect(compareVersions('3.2.4', '3.2.4')).toBe(0)
  })

  it('does not order a local build', () => {
    expect(compareVersions('dev', '3.2.4')).toBe(0)
    expect(compareVersions('3.2.4', 'v3.3.0')).toBe(0)
  })
})

describe('versionSummary', () => {
  it('says up to date only after a check', () => {
    expect(versionSummary(status()).label).toBe('Version 3.3.0 disponible')
    expect(versionSummary(status({ latest: { ...release, newer: false } })).label).toBe('À jour')
    expect(versionSummary(status({ latest: null, checkedAt: null })).label).toBe(
      'Pas encore vérifiée',
    )
    expect(
      versionSummary(
        status({ latest: { ...release, newer: false }, unavailable: 'development_build' }),
      ).label,
    ).toBe('Version de développement')
  })
})

describe('updateObstacle', () => {
  it('has nothing to say when the update can be installed, or when there is none', () => {
    expect(updateObstacle(status())).toBeNull()
    expect(
      updateObstacle(
        status({ unavailable: 'not_installed', latest: { ...release, newer: false } }),
      ),
    ).toBeNull()
  })

  it('gives the command when the installer solves it', () => {
    expect(updateObstacle(status({ unavailable: 'not_installed' }))?.command).toBe(installCommand)
    expect(updateObstacle(status({ unavailable: 'polkit_missing' }))?.text).toContain('polkitd')
    expect(updateObstacle(status({ unavailable: 'disabled' }))?.text).toContain(
      'self_update_enabled',
    )
  })

  it('refuses a release without a signature', () => {
    const obstacle = updateObstacle(status({ latest: { ...release, installable: false } }))
    expect(obstacle?.text).toContain("n'est pas signée")
    expect(obstacle?.command).toBeNull()
  })

  it('gives the Docker command in a container, never the installer', () => {
    const obstacle = updateObstacle(status({ unavailable: 'container' }))
    expect(obstacle?.command).toBe('docker compose pull && docker compose up -d')
    expect(obstacle?.text).toContain('Docker')
  })
})

describe('noteLines', () => {
  it('keeps the titles and the lists, and any markup as text', () => {
    expect(
      noteLines(
        '## MonoOps v3.3.0\n\n### Nouveautés\r\n\n- feat(ui): page (abc)\nTexte <b>brut</b>\nsur deux lignes\n\nSuite\n\n### Installation\n\nArchives',
      ),
    ).toEqual([
      { kind: 'heading', text: 'Nouveautés' },
      { kind: 'item', text: 'feat(ui): page (abc)' },
      { kind: 'text', text: 'Texte <b>brut</b> sur deux lignes' },
      { kind: 'text', text: 'Suite' },
    ])
    expect(noteLines('')).toEqual([])
  })
})

describe('updateSteps', () => {
  const states = (stage: UpdateRun['stage']) =>
    updateSteps({ ...run, stage }).map((step) => step.state)

  it('follows the stages in order', () => {
    expect(states('starting')).toEqual(['current', 'pending', 'pending', 'pending', 'pending'])
    expect(states('verify')).toEqual(['done', 'current', 'pending', 'pending', 'pending'])
    expect(states('restart')).toEqual(['done', 'done', 'done', 'done', 'current'])
  })

  it('shows the return to the previous version alone', () => {
    expect(updateSteps({ ...run, stage: 'rollback' })).toEqual([
      { label: 'Retour à la version 3.2.4', state: 'current' },
    ])
  })
})

describe('updateOutcome', () => {
  const failed: UpdateRun = {
    ...run,
    state: 'failed',
    stage: 'rollback',
    failure: 'new_version_unhealthy',
    message: 'not ready in time',
  }

  it('says nothing while it runs or without any update', () => {
    expect(updateOutcome(status())).toBeNull()
    expect(updateOutcome(status({ run }))).toBeNull()
  })

  it('reports a success until the next release', () => {
    const done = { ...run, state: 'succeeded' as const }
    expect(updateOutcome(status({ run: done, currentVersion: '3.3.0', latest: null }))).toEqual({
      tone: 'success',
      title: 'MonoOps 3.3.0 est installé',
      detail: 'Mis à jour depuis la version 3.2.4.',
      technical: null,
    })
    expect(
      updateOutcome(
        status({
          run: done,
          currentVersion: '3.3.0',
          latest: { ...release, version: '3.4.0' },
        }),
      ),
    ).toBeNull()
  })

  it('tells what became of the previous version', () => {
    const restored = updateOutcome(status({ run: { ...failed, rollback: 'done' } }))
    expect(restored?.tone).toBe('warning')
    expect(restored?.detail).toContain('La version 3.2.4 et sa base ont été rétablies')
    expect(restored?.technical).toBe('not ready in time')
    const lost = updateOutcome(status({ run: { ...failed, rollback: 'failed' } }))
    expect(lost?.tone).toBe('danger')
    expect(lost?.detail).toContain('/var/lib/monoops-update/previous')
    const untouched = updateOutcome(status({ run: { ...failed, failure: 'invalid_signature' } }))
    expect(untouched?.detail).toBe(
      "La signature de la release n'est pas valable : rien n'a été installé.",
    )
  })

  it('forgets a failure once the version was installed by hand', () => {
    for (const currentVersion of ['3.3.0', '3.4.0']) {
      expect(updateOutcome(status({ run: failed, currentVersion }))).toBeNull()
    }
  })
})

describe('updateNotice', () => {
  it('shows an available release to administrators only', () => {
    expect(updateNotice(status(), '3.2.4', true)).toEqual({
      kind: 'available',
      label: 'Mise à jour 3.3.0 disponible',
    })
    expect(updateNotice(status(), '3.2.4', false)).toBeNull()
    expect(updateNotice(undefined, '3.2.4', true)).toBeNull()
  })

  it('shows everyone a running update, then the reload', () => {
    expect(updateNotice(status({ run }), '3.2.4', false)?.kind).toBe('running')
    expect(updateNotice(status({ currentVersion: '3.3.0' }), '3.2.4', false)).toEqual({
      kind: 'reload',
      label: 'Recharger pour la version 3.3.0',
    })
    // A local interface or Manager has no version to compare.
    expect(updateNotice(status({ latest: null }), 'dev', true)).toBeNull()
  })
})

describe('checkFailureText', () => {
  it('explains why GitHub could not be read', () => {
    expect(checkFailureText(status())).toBeNull()
    expect(checkFailureText(status({ checkFailure: 'rate_limited' }))).toContain('limite')
  })
})
