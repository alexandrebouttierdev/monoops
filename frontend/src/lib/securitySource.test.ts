import { describe, expect, it } from 'vitest'
import { securitySourceSchema, type SecuritySourceValues } from '../schemas/securitySource'
import { eveSource, securitySource, sourceTest, syslogSource } from '../test/security'
import type { SourceTest } from './api/securityModule'
import {
  certificateDownload,
  certificateWarning,
  keepsSecret,
  newSourceValues,
  preparation,
  retentionLimits,
  sourceInput,
  sourceTarget,
  sourceToValues,
  testSteps,
  testVerdict,
} from './securitySource'

const issues = (values: Partial<SecuritySourceValues>, directories = ['/var/log/suricata']) => {
  const parsed = securitySourceSchema({ secretKept: () => false, directories }).safeParse({
    ...newSourceValues(),
    name: 'Source',
    ...values,
  })
  return parsed.success ? [] : parsed.error.issues.map((issue) => issue.path.join('.'))
}

describe('form of a CrowdSec source', () => {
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

  it('does not ask for what the other types need', () => {
    expect(issues({ secret: 'x', port: '', senders: '', path: '' })).toEqual([])
    expect(issues({})).toEqual(['secret'])
  })
})

describe('form of a Suricata source', () => {
  it('proposes a file of a directory the machine allows', () => {
    const values = newSourceValues({ eveDirectories: ['/srv/ids'] })
    expect(values.path).toBe('/srv/ids/eve.json')
    expect(issues({ form: 'file' })).toEqual([])
    for (const path of ['', 'eve.json', '/etc/shadow', '/var/log/suricata/../auth.log', '/var//x'])
      expect(issues({ form: 'file', path })).toEqual(['path'])
    // The server knows better when the directories are not told.
    expect(issues({ form: 'file', path: '/srv/eve.json' }, [])).toEqual([])
    expect(sourceInput({ ...values, form: 'file', name: ' Sonde ', eventTypes: ['dns'] })).toEqual({
      name: 'Sonde',
      type: 'suricata',
      enabled: true,
      access: 'file',
      settings: { path: '/srv/ids/eve.json', eventTypes: ['dns'] },
    })
  })

  it('wants the senders of a port, and never every address', () => {
    const syslog = { form: 'syslog' as const, protocol: 'tcp' as const }
    expect(issues({ ...syslog, senders: '192.0.2.1, 198.51.100.0/24\n2001:db8::/32' })).toEqual([])
    for (const senders of ['', 'pare-feu', '192.0.2.300', '0.0.0.0/0', '::/0'])
      expect(issues({ ...syslog, senders })).toEqual(['senders'])
    for (const port of ['', '514', '65536', '6514.5'])
      expect(issues({ ...syslog, senders: '192.0.2.1', port })).toEqual(['port'])
  })

  it('asks for a certificate with TLS only', () => {
    const syslog = { form: 'syslog' as const, senders: '192.0.2.1' }
    expect(issues(syslog)).toEqual(['certificateName'])
    expect(issues({ ...syslog, certificateName: 'monoops.example' })).toEqual([])
    expect(issues({ ...syslog, certificateName: 'https://monoops' })).toEqual(['certificateName'])
    expect(issues({ ...syslog, certificateMode: 'paste' })).toEqual(['certificate', 'privateKey'])
    expect(issues({ ...syslog, protocol: 'udp' })).toEqual([])
  })

  it('takes the address of this page for the senders, unless it is local', () => {
    const name = (hostname: string) => newSourceValues({ hostname }).certificateName
    expect(name('monoops.example')).toBe('monoops.example')
    expect(name('[2001:db8::1]')).toBe('2001:db8::1')
    for (const hostname of ['localhost', '127.0.0.1', '[::1]']) expect(name(hostname)).toBe('')
  })

  it('keeps, creates or takes a certificate, and sends a key only once', () => {
    const values = sourceToValues(syslogSource())
    const stored = syslogSource().settings!.certificate
    expect(values.certificateMode).toBe('keep')
    expect(sourceInput(values)).toMatchObject({ settings: { certificate: stored, port: 6514 } })
    expect(sourceInput(values)).not.toHaveProperty('secret')
    expect(sourceInput(values)).not.toHaveProperty('certificateName')
    const created = sourceInput({ ...values, certificateMode: 'create', certificateName: 'a.b' })
    expect(created).toMatchObject({ certificateName: 'a.b', settings: { certificate: '' } })
    const pasted = sourceInput({ ...values, certificateMode: 'paste', privateKey: ' KEY ' })
    expect(pasted.secret).toBe('KEY')
    const clear = sourceInput({ ...values, protocol: 'tcp', certificateMode: 'create' })
    expect(clear).not.toHaveProperty('certificateName')
    expect(clear.settings).not.toHaveProperty('certificate')
  })

  it('warns a month before the certificate ends', () => {
    const source = syslogSource({ certificateExpiresAt: '2027-01-20T10:00:00Z' })
    expect(certificateWarning(source, new Date('2026-12-28'))).toMatch(/expire le 20 janv\. 2027/)
    expect(certificateWarning(source, new Date('2026-12-01'))).toBeNull()
    expect(certificateWarning(securitySource(), new Date())).toBeNull()
    expect(certificateDownload('A+B')).toBe('data:application/x-pem-file,A%2BB%0A')
  })

  it('says what a source reads, and the limit of the records it keeps', () => {
    expect(sourceTarget(null)).toBeNull()
    expect(sourceTarget(eveSource().settings)).toBe('/var/log/suricata/eve.json')
    expect(sourceTarget(syslogSource().settings)).toBe('port 6514, depuis 192.0.2.1')
    const limits = (types: Array<'stats' | 'dns'>) =>
      retentionLimits({
        sources: [eveSource({ eventTypes: types })],
        maxEvents: 50,
        maxRecords: 20,
      })
    expect(limits(['stats'])).toBe('50 événements')
    expect(limits(['dns'])).toBe('50 événements, plus 20 relevés du trafic')
  })
})

describe('test of a source', () => {
  const machine = sourceInput(sourceToValues(securitySource()))

  it('names the step that failed and does not vouch for the next ones', () => {
    const test = sourceTest({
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
    })
    expect(testVerdict(test)).toBe('échec à l’étape 3 sur 4')
    const steps = testSteps(test, machine)
    expect(steps[1].detail).toBe('Sans objet : connexion HTTP.')
    expect(steps[2].detail).toMatch(/^Identifiants refusés\./)
    expect(steps[3].detail).toBe('Non vérifiée.')
  })

  it('says what a bouncer key cannot read', () => {
    const steps: SourceTest['steps'] = [{ name: 'read', status: 'ok', error: null }]
    const bouncer = { ...machine, access: 'bouncer' as const }
    expect(testSteps(sourceTest({ steps, decisions: 1 }), bouncer)[0].detail).toBe(
      '1 décision active. Alertes non accessibles avec une clé Bouncer.',
    )
    expect(testSteps(sourceTest({ steps, alerts: 5, decisions: 2 }), machine)[0].detail).toBe(
      '5 alertes lues et 2 décisions actives.',
    )
  })

  it('does not take an open port for a message received', () => {
    const test = sourceTest({
      steps: [
        { name: 'port', status: 'ok', error: null },
        { name: 'certificate', status: 'ok', error: null },
        { name: 'message', status: 'waiting', error: null },
      ],
      certificateExpiresAt: '2036-12-28T10:00:00Z',
    })
    expect(testVerdict(test)).toBe('en attente')
    const details = testSteps(test, sourceInput(sourceToValues(syslogSource()))).map(
      (step) => step.detail,
    )
    expect(details).toEqual([
      'MonoOps peut écouter sur le port 6514.',
      'Valable jusqu’au 28 déc. 2036.',
      'Rien encore de 192.0.2.1. MonoOps écoute dès que la source est enregistrée.',
    ])
  })

  it('does not vouch for an empty file', () => {
    const file = sourceInput(sourceToValues(eveSource()))
    const steps: SourceTest['steps'] = [{ name: 'format', status: 'ok', error: null }]
    expect(testSteps(sourceTest({ steps, lines: 0 }), file)[0].detail).toMatch(/^Fichier vide/)
    expect(testSteps(sourceTest({ steps, lines: 12 }), file)[0].detail).toMatch(
      /^12 événements EVE lus/,
    )
  })
})

describe('preparation', () => {
  it('never proposes a command that rewrites the files of CrowdSec', () => {
    // Without "-f -", cscli overwrites the credentials of the local agent.
    expect(preparation(newSourceValues()).command).toMatch(/ -f -$/)
  })

  it('only looks at the rights of a file, whatever its name', () => {
    const values = { ...newSourceValues(), form: 'file' as const, path: "/var/log/suricata/a'b" }
    expect(preparation(values).command).toBe(`stat -c '%U %G %a' '/var/log/suricata/a'\\''b'`)
    expect(preparation({ ...values, form: 'syslog' }).text).toMatch(/port 6514 en TLS/)
  })
})
