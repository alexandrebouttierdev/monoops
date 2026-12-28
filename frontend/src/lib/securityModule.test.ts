import { describe, expect, it } from 'vitest'
import {
  crowdSecSummary,
  securityBar,
  securityDecision,
  securityEvent,
  securityOverview,
  securitySource,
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
  eventRow,
  eventTotals,
  filterSeverities,
  keepsSecret,
  overviewHeadline,
  preparation,
  rankedItems,
  shortDuration,
  sourceInput,
  sourceProblem,
  sourceState,
  sourceToValues,
  testSteps,
  testVerdict,
  toolState,
} from './securityModule'
import type { SourceTest } from './api/securityModule'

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

describe('form of a source', () => {
  const source = securitySource()

  it('sends the secret only when it was typed', () => {
    const values = sourceToValues(source)
    expect(sourceInput(values)).not.toHaveProperty('secret')
    expect(sourceInput({ ...values, secret: 'x' }).secret).toBe('x')
    expect(sourceInput({ ...values, access: 'bouncer' }).settings.machineId).toBe('')
  })

  it('asks for the secret again when it would go elsewhere', () => {
    const values = sourceToValues(source)
    expect(keepsSecret(source, { ...values, name: 'Autre', intervalSeconds: '90' })).toBe(true)
    expect(keepsSecret(source, { ...values, url: 'http://127.0.0.1:8080/' })).toBe(true)
    expect(keepsSecret(source, { ...values, url: 'http://192.0.2.9:8080' })).toBe(false)
    expect(keepsSecret(source, { ...values, machineId: 'other' })).toBe(false)
    expect(keepsSecret(source, { ...values, access: 'bouncer' })).toBe(false)
    expect(keepsSecret(source, { ...values, caCertificate: 'PEM' })).toBe(false)
  })

  it('names the step that failed and does not vouch for the next ones', () => {
    const test: SourceTest = {
      ok: false,
      steps: [
        { name: 'address', status: 'ok', error: null },
        { name: 'certificate', status: 'skipped', error: null },
        {
          name: 'authentication',
          status: 'failed',
          error: { code: 'authentication', status: 401 },
        },
        { name: 'read', status: 'skipped', error: null },
      ],
      alerts: null,
      decisions: null,
    }
    expect(testVerdict(test)).toBe('échec à l’étape 3 sur 4')
    const steps = testSteps(test, 'machine')
    expect(steps[1].detail).toBe('Sans objet : connexion HTTP.')
    expect(steps[2].detail).toMatch(/^Identifiants refusés\./)
    expect(steps[3].detail).toBe('Non vérifiée.')
  })

  it('says what a bouncer key cannot read', () => {
    const steps: SourceTest['steps'] = [{ name: 'read', status: 'ok', error: null }]
    expect(testSteps({ ok: true, steps, alerts: null, decisions: 1 }, 'bouncer')[0].detail).toBe(
      '1 décision active. Alertes non accessibles avec une clé Bouncer.',
    )
    expect(testSteps({ ok: true, steps, alerts: 5, decisions: 2 }, 'machine')[0].detail).toBe(
      '5 alertes lues et 2 décisions actives.',
    )
  })

  it('never proposes a command that rewrites the files of CrowdSec', () => {
    // Without "-f -", cscli overwrites the credentials of the local agent.
    expect(preparation('machine').command).toMatch(/ -f -$/)
  })
})
