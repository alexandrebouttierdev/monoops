import { describe, expect, it } from 'vitest'
import {
  eveSource,
  securityBar,
  securityOverview,
  suricataOverview,
  suricataSummary,
  syslogSource,
} from '../test/security'
import { severitySplit, suricataBlock, suricataDetail, suricataState } from './suricata'

const now = new Date('2026-12-27T20:00:00Z')
const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000).toISOString()
const firewall = syslogSource({ lastReceivedAt: ago(40), lastSuccessAt: ago(5) })
const unknown = { ...suricataSummary, alerts: null, signatures: [], lastAlertAt: null }

describe('state of Suricata', () => {
  const label = (...args: Parameters<typeof suricataState>) => suricataState(...args).label

  it('gives the age of the last alert only while it is read', () => {
    expect(label([firewall], ago(40), now)).toBe('Dernière alerte il y a 40 s')
    expect(label([firewall], null, now)).toBe('À jour, aucune alerte')
    expect(label([syslogSource({ lastReceivedAt: null })], null, now)).toBe(
      'En attente du premier message',
    )
    expect(label([{ ...firewall, status: 'error', failingSince: ago(480) }], ago(40), now)).toBe(
      'Injoignable depuis 8 min',
    )
  })

  it('says that nothing came for hours, unless another source still brings something', () => {
    const silent = { ...firewall, lastReceivedAt: ago(7 * 3600) }
    expect(label([silent], ago(7 * 3600), now)).toBe('Rien reçu depuis 7 h')
    expect(label([silent, eveSource({ lastReceivedAt: ago(9) })], ago(9), now)).toMatch(
      /^Dernière alerte/,
    )
  })
})

describe('severities', () => {
  it('writes the five severities, and "none" only when there are some', () => {
    const split = severitySplit(securityBar({ critical: 1, high: 5, low: 2 }))
    expect(split.counts.map((count) => [count.look.label, count.value])).toEqual([
      ['Critique', '1'],
      ['Élevée', '5'],
      ['Moyenne', '0'],
      ['Faible', '2'],
      ['Information', '0'],
    ])
    expect(split.parts).toEqual([
      { level: 'severe', count: 6 },
      { level: 'other', count: 2 },
    ])
    expect(severitySplit(securityBar({ none: 3 })).summary).toMatch(/Sans sévérité 3$/)
  })
})

describe('block of Suricata', () => {
  const block = (overrides: Parameters<typeof securityOverview>[0]) =>
    suricataBlock(securityOverview({ sources: [firewall], ...overrides }), now)

  it('is absent without a source', () => {
    expect(block({ suricata: null })).toBeNull()
  })

  it('tells "nothing known" from "nothing reported"', () => {
    const waiting = block({
      suricata: unknown,
      sources: [syslogSource({ lastReceivedAt: null })],
    })
    expect(waiting).toMatchObject({
      unknown: { title: 'En attente du premier message' },
      quiet: null,
      split: null,
    })
    const quiet = block({
      suricata: { ...suricataSummary, alerts: { ...suricataSummary.alerts!, total: 0 } },
    })
    expect(quiet).toMatchObject({ unknown: null, quiet: 'Aucune alerte sur 24 h', split: null })
  })

  it('greys the numbers that stop before now, and says why', () => {
    expect(block({ suricata: suricataSummary })).toMatchObject({ stale: false, note: null })
    const silent = block({
      suricata: suricataSummary,
      sources: [{ ...firewall, lastReceivedAt: ago(7 * 3600) }],
    })
    expect(silent?.stale).toBe(true)
    expect(silent?.note).toMatch(/MonoOps ne peut pas le savoir/)
  })
})

describe('page of Suricata', () => {
  const detail = (overrides: Parameters<typeof suricataOverview>[0] = {}) =>
    suricataDetail(suricataOverview({ sources: [firewall], ...overrides }), now)
  const title = (counts: Parameters<typeof securityBar>[0], total = 9) =>
    detail({
      summary: {
        ...suricataSummary,
        alerts: { ...suricataSummary.alerts!, total, severities: securityBar(counts) },
      },
    }).headline.title

  it('leads with the most serious alerts', () => {
    expect(title({ critical: 1, high: 5 })).toBe('1 alerte critique et 5 élevées')
    expect(title({ critical: 2 })).toBe('2 alertes critiques')
    expect(title({ high: 1 })).toBe('1 alerte élevée')
    expect(title({ low: 9 })).toBe('9 alertes sur 24 h')
    expect(title({}, 0)).toBe('Aucune alerte sur 24 h')
    expect(detail({ summary: unknown }).headline.title).toBe('Suricata n’a pas pu être lu')
    expect(
      detail({
        summary: unknown,
        sources: [{ ...firewall, enabled: false, status: 'disabled' }],
      }).headline.title,
    ).toBe('Suricata n’est plus lu')
  })

  it('names what Suricata left out and leads to the events of the rest', () => {
    const view = detail()
    expect(view.signatures[1]).toMatchObject({ category: 'Sans catégorie', value: '84' })
    expect(view.signaturesShown).toBe('2 premières sur 23')
    expect(view.categories.map((item) => [item.name, 'to' in item])).toEqual([
      ['Misc Attack', true],
      ['Sans catégorie', false],
    ])
    const addresses = Array.from({ length: 10 }, (_, index) => ({ name: `ip${index}`, count: 9 }))
    const long = detail({ summary: { ...suricataSummary, addresses } })
    expect([long.addresses.length, long.addressesShown]).toEqual([6, '6 premières sur 41'])
    expect(view.addresses[0]).toHaveProperty(
      'to',
      '/security/events?q=203.0.113.45&tool=suricata&period=24h',
    )
  })

  it('counts apart the messages, the alerts and the records of the traffic', () => {
    const counts = (source = firewall, refused = 0) =>
      detail({
        sources: [source],
        intake: [{ sourceId: source.id, received: 5000, unreadable: 1, dropped: 2, refused }],
        records: { flow: 1200, dns: 0 },
      })
    expect(counts().intake[0]).toMatchObject({
      counts: expect.stringMatching(/^5\s000 messages lus, 1 illisible, 2 non conservés\.$/),
      refused: null,
      sensor: null,
    })
    expect(counts(firewall, 3).intake[0].refused).toMatch(/^3 envois refusés/)
    expect(counts(eveSource()).intake[0].counts).toMatch(/lignes lues, .* 2 non conservées/)
    expect(counts().records.map((record) => [record.label, record.kind])).toEqual([
      ['Flux réseau', 'flow'],
    ])
  })

  it('warns when the sensor itself loses packets', () => {
    const sensor = { reportedAt: ago(9), uptimeSeconds: 7200, packets: 1000, dropped: 32 }
    const view = detail({ sources: [{ ...firewall, sensor }] })
    expect(view.blindSensors).toMatchObject([{ name: 'Pare-feu', share: '3,2 %' }])
    expect(view.intake[0].sensor).toMatch(/démarré depuis 2 h : 1\s000 paquets vus, 32 perdus/)
    expect(
      detail({ sources: [{ ...firewall, sensor: { ...sensor, dropped: 1 } }] }).blindSensors,
    ).toEqual([])
  })
})
