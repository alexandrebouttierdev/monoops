import { describe, expect, it } from 'vitest'
import {
  crowdSecSummary,
  eveSource,
  securityBar,
  securityDecision,
  securityEvent,
  securityOverview,
  securitySource,
  suricataEvent,
  suricataSummary,
  syslogSource,
} from '../test/security'
import {
  barSeries,
  barTicks,
  crowdSecBlock,
  crowdSecDetailFigures,
  crowdSecFigures,
  decisionRow,
  decisionsHeadline,
  eventFields,
  eventLook,
  eventNote,
  eventRow,
  eventsPath,
  eventTotals,
  failingSources,
  filterSeverities,
  keptRecords,
  overviewHeadline,
  rankedItems,
  shortDuration,
  sourceKind,
  sourceProblem,
  sourceState,
  toolState,
} from './securityModule'

const now = new Date('2026-12-27T20:00:00Z')
const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000).toISOString()
const failing = securitySource({
  status: 'error',
  lastSuccessAt: ago(500),
  failingSince: ago(480),
  lastError: 'connection',
})

describe('durations and states', () => {
  it('writes a duration with its two main units', () => {
    expect([12, 2880, 14_220, 77_990, 86_400, 273_600].map(shortDuration)).toEqual([
      '12 s',
      '48 min',
      '3 h 57',
      '21 h 39',
      '1 j',
      '3 j 4 h',
    ])
  })

  it('tells a source that was never read from one that answers', () => {
    expect(sourceState(securitySource({ lastSuccessAt: ago(12) }), now)).toEqual({
      tone: 'success',
      label: 'À jour',
      detail: 'lue il y a 12 s',
    })
    expect(sourceState(securitySource({ status: 'pending', lastSuccessAt: null }), now).label).toBe(
      'Première lecture',
    )
    expect(sourceState(failing, now)).toEqual({
      tone: 'danger',
      label: 'En erreur',
      detail: 'depuis 8 min',
    })
  })

  it('tells an open port, a calm network and a source that works apart', () => {
    const received = (seconds: number) => syslogSource({ lastReceivedAt: ago(seconds) })
    expect(sourceState(syslogSource({ lastReceivedAt: null }), now)).toEqual({
      tone: 'neutral',
      label: 'Port ouvert',
      detail: 'en attente du premier message',
    })
    expect(sourceState(received(40), now).detail).toBe('reçu il y a 40 s')
    expect(sourceState(received(6 * 3600), now)).toEqual({
      tone: 'warning',
      label: 'Rien reçu',
      detail: 'depuis 6 h',
    })
    // A file is read even when nothing is written to it.
    expect(
      sourceState(eveSource({ lastReceivedAt: null, lastSuccessAt: ago(9) }), now),
    ).toMatchObject({ tone: 'success', detail: 'lue il y a 9 s' })
    expect([syslogSource(), eveSource(), securitySource()].map(sourceKind)).toEqual([
      'Suricata, syslog TLS',
      'Suricata, fichier EVE',
      'CrowdSec, compte Machine',
    ])
    expect(failingSources([failing, syslogSource()])?.label).toBe('1 source en erreur')
    expect(failingSources([syslogSource()])).toBeNull()
  })

  it('sums up the sources of a tool without hiding the one that fails', () => {
    const fine = securitySource({ id: 's2', lastSuccessAt: ago(40) })
    expect(toolState([failing], now).label).toBe('Injoignable depuis 8 min')
    expect(toolState([failing, fine], now).label).toBe('1 source sur 2 en erreur')
    expect(toolState([fine, securitySource({ lastSuccessAt: ago(12) })], now).label).toBe(
      'À jour, il y a 40 s',
    )
    // A disabled source does not count.
    expect(toolState([fine, { ...failing, enabled: false, status: 'disabled' }], now).tone).toBe(
      'success',
    )
  })

  it('explains every failure and dates an HTTP status', () => {
    expect(sourceProblem('authentication', 401).title).toBe('Identifiants refusés')
    expect(sourceProblem('http_status', 502).title).toBe('Réponse en erreur (502)')
    expect(sourceProblem('from_a_later_version', null).title).toBe('Lecture impossible')
  })
})

describe('bars', () => {
  const overview = securityOverview()

  it('scales each source on its own and keeps the empty slots', () => {
    const [series] = barSeries(overview.timelines, overview.sources, overview.window)
    expect(series).toMatchObject({ name: 'LAPI locale', total: '37 alertes', max: 14 })
    expect(series.withoutSeverity).toBe(true)
    expect(series.bars).toHaveLength(24)
    expect(series.bars[0].parts).toEqual([{ level: 'other', count: 14, share: 1 }])
    expect(series.bars[23].parts).toEqual([])
    expect(series.summary).toBe('LAPI locale, 37 alertes sur 24 heures, au plus 14 en une heure')
  })

  it('stacks the severities a tool gives and draws nothing for a quiet period', () => {
    const [mixed, quiet] = barSeries(
      [
        { sourceId: 's1', total: 4, bars: [securityBar({ high: 1, medium: 1, low: 1, none: 1 })] },
        { sourceId: 's2', total: 0, bars: [securityBar()] },
      ],
      overview.sources,
      overview.window,
    )
    expect(mixed.withoutSeverity).toBe(false)
    expect(mixed.bars[0].parts.map((part) => [part.level, part.count])).toEqual([
      ['severe', 1],
      ['medium', 1],
      ['other', 2],
    ])
    expect(quiet).toMatchObject({
      name: 'Source',
      max: 0,
      summary: 'Source, 0 alerte sur 24 heures',
    })
  })

  it('labels the hours of a day and the days of a month', () => {
    expect(barTicks(overview.window, 8)).toHaveLength(8)
    expect(barTicks({ ...overview.window, name: '30d' }, 2)[0]).toMatch(/26 déc/)
  })

  it('ranks with the longest bar full', () => {
    expect(rankedItems(crowdSecSummary.scenarios, 1)).toEqual([
      { name: 'crowdsecurity/ssh-bf', count: 12, value: '12', share: 1 },
    ])
  })
})

describe('headlines', () => {
  it('never takes unread for zero', () => {
    expect(eventTotals([])).toBeNull()
    const unread = securityOverview({
      sources: [securitySource({ status: 'pending', lastSuccessAt: null })],
      timelines: [],
      crowdsec: { alerts: null, decisions: null, scenarios: [] },
    })
    expect(overviewHeadline(unread).title).toBe('Première lecture en cours')
    expect(
      overviewHeadline({ ...unread, sources: [{ ...failing, lastSuccessAt: null }] }).title,
    ).toBe('Aucune source n’a pu être lue')
  })

  it('leads with the severe events, or with the total when none is known', () => {
    expect(overviewHeadline(securityOverview()).title).toBe('37 événements sur 24 h')
    expect(
      overviewHeadline(
        securityOverview({
          timelines: [{ sourceId: 's1', total: 9, bars: [securityBar({ critical: 1, high: 5 })] }],
        }),
      ),
    ).toEqual({ title: '6 événements graves sur 24 h', text: '1 critique et 5 élevés.' })
    expect(
      overviewHeadline(
        securityOverview({ timelines: [{ sourceId: 's1', total: 0, bars: [securityBar()] }] }),
      ).title,
    ).toBe('Aucun événement sur 24 h')
  })

  it('tells which tool gives the severities', () => {
    const both = (counts: Parameters<typeof securityBar>[0]) =>
      overviewHeadline(
        securityOverview({
          sources: [securitySource(), syslogSource()],
          suricata: suricataSummary,
          timelines: [
            { sourceId: 's1', total: 3, bars: [securityBar({ none: 3 })] },
            { sourceId: 'fw', total: 6, bars: [securityBar(counts)] },
          ],
        }),
      )
    expect(both({ critical: 1, high: 5 })).toEqual({
      title: '6 événements graves sur 24 h',
      text: '1 critique et 5 élevés. Tous relevés par Suricata. CrowdSec ne donne pas de sévérité à ses alertes.',
    })
    expect(both({ low: 6 }).text).toMatch(/^Suricata n’en signale aucun de critique/)
    const waiting = securityOverview({
      sources: [syslogSource({ lastReceivedAt: null })],
      timelines: [],
      crowdsec: null,
      suricata: { ...suricataSummary, alerts: null },
    })
    expect(overviewHeadline(waiting).title).toBe('En attente du premier message')
  })

  it('speaks of the decisions when a bouncer key gives nothing else', () => {
    expect(
      overviewHeadline(
        securityOverview({
          sources: [securitySource({ access: 'bouncer' })],
          timelines: [],
          crowdsec: { ...crowdSecSummary, alerts: null, scenarios: [] },
        }),
      ).title,
    ).toBe('9 décisions actives sur 6 adresses')
  })

  it('counts the targets that are not addresses and says when it is a minimum', () => {
    const decisions = crowdSecSummary.decisions!
    expect(
      decisionsHeadline({
        ...crowdSecSummary,
        decisions: { ...decisions, active: 3, addresses: 1, otherTargets: 2, truncated: true },
      }),
    ).toBe('Au moins 3 décisions actives sur 1 adresse et 2 autres cibles')
    expect(decisionsHeadline({ ...crowdSecSummary, decisions: { ...decisions, active: 0 } })).toBe(
      'Aucune décision active',
    )
  })
})

describe('figures of CrowdSec', () => {
  it('writes a dash, not zero, for what the access does not give', () => {
    const { figures } = crowdSecFigures(
      { ...crowdSecSummary, alerts: null },
      [securitySource({ access: 'bouncer' })],
      now,
    )
    expect(figures.map((figure) => [figure.value, figure.detail])).toEqual([
      ['—', 'non accessibles'],
      ['9', 'en ce moment'],
      ['6', 'par ces décisions'],
    ])
  })

  it('dates the numbers of a source that stopped answering', () => {
    const { figures, stale } = crowdSecFigures(crowdSecSummary, [failing], now)
    expect(stale).toBe(true)
    expect(figures.every((figure) => figure.detail.startsWith('relevé à '))).toBe(true)
    // Another source still answers: the numbers are not all old.
    expect(
      crowdSecFigures(crowdSecSummary, [failing, securitySource({ id: 's2' })], now).stale,
    ).toBe(false)
  })

  it('details the ended decisions', () => {
    const { figures } = crowdSecDetailFigures(crowdSecSummary, [securitySource()], '7d', now)
    expect(figures.map((figure) => figure.value)).toEqual(['37', '11', '9', '6', '14'])
    expect(figures[4].detail).toBe('11 expirées, 3 levées sur 7 j')
  })

  it('shows no block without an enabled source, and no number before the first reading', () => {
    expect(crowdSecBlock(securityOverview({ crowdsec: null }), now)).toBeNull()
    expect(
      crowdSecBlock(
        securityOverview({ crowdsec: { alerts: null, decisions: null, scenarios: [] } }),
        now,
      )?.pending,
    ).toBe(true)
  })
})

describe('events and decisions', () => {
  it('keeps "no severity" apart from a low one', () => {
    expect(eventRow(securityEvent(), now).severity).toMatchObject({
      label: 'Sans sévérité',
      known: false,
    })
    expect(filterSeverities('severe')).toEqual(['critical', 'high'])
    expect(filterSeverities('all')).toEqual([])
  })

  it('lists only what the tool gave', () => {
    const labels = (event = securityEvent()) => eventFields(event).map((field) => field.label)
    expect(labels()).toEqual(['Source', 'Signalé le', 'Origine', 'Événements', 'Décision'])
    expect(labels(securityEvent({ country: 'FR', asName: 'EXAMPLE' }))).toContain('Pays')
    expect(eventFields(securityEvent({ scope: 'Range', address: '203.0.113.0/24' }))[2].value).toBe(
      '203.0.113.0/24 (range)',
    )
    expect(eventFields(securityEvent({ action: null })).at(-1)?.value).toBe('Aucune')
  })

  it('details an alert of the network from its origin to its target', () => {
    const event = suricataEvent()
    expect(eventRow(event, now)).toMatchObject({
      detail: 'Pare-feu, Attempted Administrator Privilege Gain',
      address: '203.0.113.45',
      target: '192.0.2.10:443',
    })
    expect(eventFields(event).map((field) => [field.label, field.value])).toEqual([
      ['Source', 'Pare-feu (Suricata)'],
      ['Signalé le', expect.any(String)],
      ['Origine', '203.0.113.45:51234'],
      ['Destination', '192.0.2.10:443'],
      ['Protocole', 'TCP, http'],
      ['Catégorie', 'Attempted Administrator Privilege Gain'],
      ['Signature', 'SID 2034647'],
      ['Priorité', '1 dans Suricata'],
      ['Trafic', 'Laissé passer'],
    ])
    expect(
      eventRow(suricataEvent({ targetAddress: '2001:db8::1', targetPort: 443 }), now).target,
    ).toBe('[2001:db8::1]:443')
    expect(eventNote(event)).toMatch(/sans le bloquer/)
    expect(eventNote(suricataEvent({ action: 'blocked' }))).toMatch(/^Suricata a bloqué/)
  })

  it('never shows a record of the traffic as an alert', () => {
    const record = suricataEvent({ kind: 'dns', severity: 'none', category: null, action: null })
    expect(eventLook(record)).toMatchObject({ label: 'Requête DNS', known: false })
    expect(eventNote(record)).toMatch(/ce n’est pas une alerte/)
    expect(eventFields(record).map((field) => field.label)).not.toContain('Catégorie')
    // The statistics are not stored one by one.
    expect(keptRecords([syslogSource({ eventTypes: ['stats', 'tls', 'dns'] })])).toEqual([
      'dns',
      'tls',
    ])
  })

  it('leads to a search the server accepts', () => {
    expect(eventsPath({})).toBe('/security/events')
    expect(eventsPath({ severity: 'severe', tool: 'suricata', period: '24h' })).toBe(
      '/security/events?severity=severe&tool=suricata&period=24h',
    )
    const long = new URLSearchParams(eventsPath({ search: 'é'.repeat(80) }).split('?')[1])
    expect(long.get('q')).toBe('é'.repeat(50))
  })

  it('writes the time left and tells a decision typed by hand', () => {
    const at = (seconds: number) => new Date(now.getTime() + seconds * 1000).toISOString()
    expect(decisionRow(securityDecision({ expiresAt: at(7500) }), now)).toMatchObject({
      type: 'Bannissement',
      scope: null,
      scenario: 'crowdsecurity/ssh-bf',
      remaining: '2 h 05',
    })
    expect(
      decisionRow(
        securityDecision({ origin: 'cscli', scenario: "manual 'ban'", expiresAt: at(-1) }),
        now,
      ),
    ).toMatchObject({ scenario: null, remaining: 'expirée' })
  })
})
