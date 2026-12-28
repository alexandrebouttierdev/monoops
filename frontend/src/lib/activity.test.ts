import { describe, expect, it } from 'vitest'
import type { Alert } from './api/alerts'
import type { MonitorEvent } from './api/monitoring'
import { mergeActivity } from './activity'

function alert(id: string, overrides: Partial<Alert> = {}): Alert {
  return {
    id,
    ruleId: 'disk',
    ruleName: 'Disque presque plein',
    ruleType: 'host_metric',
    severity: 'warning',
    state: 'firing',
    targetKey: id,
    target: {
      kind: 'host',
      metric: 'filesystem.percent',
      labels: { mountpoint: `/${id}` },
      containerId: null,
      containerName: null,
      unit: null,
      collector: null,
      sourceId: null,
      sourceName: null,
    },
    value: 91,
    threshold: 85,
    observed: null,
    firedAt: '2026-12-27T08:00:10Z',
    acknowledgedAt: null,
    acknowledgedBy: null,
    resolvedAt: null,
    resolution: null,
    silenced: false,
    lastNotifiedAt: null,
    ...overrides,
  }
}

function event(id: string, overrides: Partial<MonitorEvent> = {}): MonitorEvent {
  return {
    id,
    containerId: 'c1',
    type: 'container.state_changed',
    severity: 'info',
    message: 'Container state or restart count changed',
    metadata: { previousState: 'running', state: 'exited' },
    occurredAt: '2026-12-27T09:00:00Z',
    ...overrides,
  }
}

const containerNames = new Map([['c1', 'jellyfin']])
const merge = (alerts: Alert[], events: MonitorEvent[], limit = 10) =>
  mergeActivity({ alerts, events, containerNames }, 'all', limit)

describe('mergeActivity', () => {
  it('lists open alerts first, then the most recent entries', () => {
    const resolved = alert('old', {
      state: 'resolved',
      ruleId: 'cpu',
      resolvedAt: '2026-12-27T09:30:00Z',
    })
    expect(merge([alert('a'), resolved], [event('e')]).map((entry) => entry.key)).toEqual([
      'alert-a',
      'alert-old',
      'event-e',
    ])
  })

  it('groups the alerts of one incident on one line', () => {
    const entries = merge(
      Array.from({ length: 33 }, (_, index) => alert(`snap${index}`)),
      [event('e')],
    )
    expect(entries).toHaveLength(2)
    expect(entries[0]).toMatchObject({
      title: 'Disque presque plein',
      detail: '33 cibles, dont Machine · Point de montage /snap0',
      to: '/alerts',
    })
  })

  it('keeps an open alert and the resolved one of the same rule apart', () => {
    const resolved = alert('b', { state: 'resolved', resolvedAt: '2026-12-27T08:05:00Z' })
    const [open, closed] = merge([alert('a'), resolved], [])
    expect(open).toMatchObject({ open: true, severity: 'Avertissement', tone: 'warning' })
    expect(closed).toMatchObject({
      open: false,
      severity: 'Avertissement, résolue',
      tone: 'neutral',
    })
  })

  it('says what changed on which container, and falls back on the message', () => {
    expect(merge([], [event('e')])[0]).toMatchObject({
      title: 'État du conteneur modifié',
      detail: 'jellyfin, En ligne → Arrêté',
      to: '/containers/c1',
    })
    expect(merge([], [event('e', { containerId: null, metadata: undefined })])[0].detail).toBe(
      'Container state or restart count changed',
    )
  })

  it('filters by kind and limits the list', () => {
    const input = { alerts: [alert('a')], events: [event('e'), event('f')], containerNames }
    expect(mergeActivity(input, 'event', 10)).toHaveLength(2)
    expect(mergeActivity(input, 'alert', 10)).toHaveLength(1)
    expect(mergeActivity(input, 'all', 2)).toHaveLength(2)
  })
})
