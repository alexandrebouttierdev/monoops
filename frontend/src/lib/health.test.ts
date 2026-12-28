import { describe, expect, it } from 'vitest'
import type { Alert } from './api/alerts'
import { formatAge, freshness, overallHealth, summarizeAlerts, type HealthInput } from './health'

function alert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 'alert',
    ruleId: 'rule',
    ruleName: 'Disque presque plein',
    ruleType: 'host_metric',
    severity: 'warning',
    state: 'firing',
    targetKey: 'host',
    target: {
      kind: 'host',
      metric: 'filesystem.percent',
      labels: {},
      containerId: null,
      containerName: null,
      unit: null,
      collector: null,
      sourceId: null,
      sourceName: null,
    },
    value: 100,
    threshold: 85,
    observed: null,
    firedAt: '2026-12-27T10:00:00Z',
    acknowledgedAt: null,
    acknowledgedBy: null,
    resolvedAt: null,
    resolution: null,
    silenced: false,
    lastNotifiedAt: null,
    ...overrides,
  }
}

const healthy: HealthInput = {
  unreachable: false,
  failed: false,
  systemStatus: 'ok',
  dockerStatus: 'ok',
  openAlerts: [],
  alertsUnknown: false,
  problemContainers: [],
  criticalResources: [],
}

describe('overallHealth', () => {
  it('says all is well only with fresh data and no alert', () => {
    expect(overallHealth(healthy)).toMatchObject({ tone: 'success', title: 'Tout fonctionne' })
  })

  it('is never healthy while alerts are open, even with working collectors', () => {
    const many = Array.from({ length: 33 }, (_, index) => alert({ id: String(index) }))
    expect(overallHealth({ ...healthy, openAlerts: many })).toMatchObject({
      tone: 'warning',
      title: '33 alertes à traiter',
      detail: 'Disque presque plein (33).',
    })
  })

  it('puts critical alerts first and counts them in words', () => {
    const openAlerts = [
      alert(),
      alert({ id: 'b', severity: 'critical', ruleName: 'Température élevée' }),
    ]
    expect(overallHealth({ ...healthy, openAlerts })).toMatchObject({
      tone: 'danger',
      title: 'Une alerte critique',
      detail: 'Température élevée.',
    })
  })

  it('keeps silenced and informative alerts out of the light', () => {
    const openAlerts = [alert({ silenced: true }), alert({ id: 'b', severity: 'info' })]
    expect(overallHealth({ ...healthy, openAlerts })).toMatchObject({
      tone: 'success',
      detail: 'Collectes à jour, aucune alerte à traiter. 1 en silence.',
    })
  })

  it('does not claim health when the alerts could not be read', () => {
    expect(overallHealth({ ...healthy, alertsUnknown: true })).toMatchObject({
      tone: 'warning',
      title: 'Alertes illisibles',
    })
  })

  it('reports the state of the collection and of the connection', () => {
    expect(overallHealth({ ...healthy, unreachable: true, failed: true }).ring).toBe('offline')
    expect(overallHealth({ ...healthy, failed: true }).title).toBe('Actualisation en échec')
    expect(overallHealth({ ...healthy, systemStatus: undefined }).ring).toBe('starting')
    expect(overallHealth({ ...healthy, systemStatus: 'starting' }).ring).toBe('starting')
    expect(overallHealth({ ...healthy, systemStatus: 'stale' }).title).toBe('Mesures en retard')
    expect(overallHealth({ ...healthy, systemStatus: 'unavailable' }).tone).toBe('danger')
    expect(overallHealth({ ...healthy, dockerStatus: 'unavailable' }).title).toBe(
      'Docker ne répond pas',
    )
  })

  it('does not claim that all is well with a resource at its limit', () => {
    expect(overallHealth({ ...healthy, criticalResources: ['Processeur'] })).toMatchObject({
      tone: 'warning',
      title: 'Processeur à surveiller',
    })
  })

  it('names the containers to check', () => {
    expect(overallHealth({ ...healthy, problemContainers: ['db'] })).toMatchObject({
      title: 'Un conteneur à vérifier',
      detail: 'db.',
    })
    expect(overallHealth({ ...healthy, problemContainers: ['a', 'b', 'c', 'd'] }).detail).toBe(
      'a, b, c…',
    )
  })
})

describe('summarizeAlerts', () => {
  it('groups by rule and shortens the list', () => {
    const names = ['A', 'A', 'B', 'C', 'D']
    expect(summarizeAlerts(names.map((ruleName) => alert({ ruleName })))).toBe(
      'A (2), B et 2 autres règles',
    )
  })
})

describe('freshness', () => {
  const now = Date.parse('2026-12-27T10:00:10Z')
  const base = {
    unreachable: false,
    failed: false,
    status: 'ok',
    lastSuccessAt: '2026-12-27T10:00:06Z',
    paused: false,
    now,
  }

  it('gives the age of the last collection', () => {
    expect(freshness(base)).toEqual({
      tone: 'success',
      label: 'Données à jour, il y a 4 s',
      short: 'À jour, il y a 4 s',
    })
    expect(freshness({ ...base, paused: true }).label).toBe('En pause, il y a 4 s')
    expect(freshness({ ...base, status: 'stale' }).tone).toBe('warning')
  })

  it('does not present an unknown state as fresh', () => {
    expect(freshness({ ...base, unreachable: true }).label).toBe('Manager injoignable, il y a 4 s')
    expect(freshness({ ...base, status: undefined }).tone).toBe('neutral')
    expect(freshness({ ...base, status: undefined, lastSuccessAt: null, failed: true }).label).toBe(
      'Mesures illisibles',
    )
    expect(freshness({ ...base, failed: true })).toMatchObject({
      tone: 'warning',
      label: 'Actualisation en échec, il y a 4 s',
    })
    expect(freshness({ ...base, status: 'unavailable', lastSuccessAt: null }).label).toBe(
      'Collecte en échec',
    )
  })

  it('formats every order of magnitude', () => {
    expect([
      formatAge(-3),
      formatAge(59),
      formatAge(60),
      formatAge(7200),
      formatAge(200_000),
    ]).toEqual(['il y a 0 s', 'il y a 59 s', 'il y a 1 min', 'il y a 2 h', 'il y a 2 j'])
  })
})
