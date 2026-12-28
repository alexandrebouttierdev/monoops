import {
  sendersFromText,
  type SecuritySourceValues,
  type SourceForm,
} from '../schemas/securitySource'
import type {
  CrowdSecAccess,
  SecuritySource,
  SecuritySourceInput,
  SecuritySourceSettings,
  SourceTest,
  SourceTestStep,
  SuricataEventType,
  SyslogProtocol,
} from './api/securityModule'
import { formatCount, formatDate, formatDateTime } from './format'
import { plural, sourceProblem } from './securityModule'

// ---- Form of a source ----

/** What can be added; the form of a source follows from it. */
export const sourceForms: ReadonlyArray<{ value: SourceForm; label: string; hint: string }> = [
  { value: 'crowdsec', label: 'CrowdSec', hint: 'Alertes et décisions, par l’API locale (LAPI)' },
  { value: 'file', label: 'Suricata, fichier', hint: 'Un fichier eve.json sur cette machine' },
  {
    value: 'syslog',
    label: 'Suricata, syslog',
    hint: 'Envoyé par un pare-feu ou une autre machine',
  },
]

export const syslogProtocols: ReadonlyArray<{ value: SyslogProtocol; label: string }> = [
  { value: 'tls', label: 'TLS' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
]

export const suricataEventTypes: ReadonlyArray<{
  value: SuricataEventType
  label: string
  hint: string
}> = [
  { value: 'anomaly', label: 'Anomalies', hint: 'Paquets et protocoles mal formés' },
  { value: 'dns', label: 'DNS', hint: 'Noms demandés' },
  { value: 'http', label: 'HTTP', hint: 'Requêtes en clair' },
  { value: 'tls', label: 'TLS', hint: 'Sessions chiffrées' },
  { value: 'flow', label: 'Flux', hint: 'Une ligne par connexion' },
  { value: 'stats', label: 'Statistiques', hint: 'Paquets vus et perdus' },
]

/**
 * Values of a new source. `hostname` is the address of this page: often the
 * one the senders will use, and never when it only names this machine.
 */
export function newSourceValues(
  context: { eveDirectories?: string[]; hostname?: string } = {},
): SecuritySourceValues {
  const hostname = (context.hostname ?? '').replace(/^\[|\]$/g, '')
  const local = hostname === 'localhost' || hostname === '::1' || hostname.startsWith('127.')
  return {
    form: 'crowdsec',
    name: '',
    enabled: true,
    access: 'machine',
    url: 'http://127.0.0.1:8080',
    machineId: 'monoops',
    secret: '',
    caCertificate: '',
    allowPlainHttp: false,
    intervalSeconds: '60',
    path: `${context.eveDirectories?.[0] ?? '/var/log/suricata'}/eve.json`,
    protocol: 'tls',
    port: '6514',
    senders: '',
    certificateMode: 'create',
    certificateName: local ? '' : hostname,
    certificate: '',
    privateKey: '',
    clientAuthority: '',
    eventTypes: [],
  }
}

export function sourceToValues(source: SecuritySource): SecuritySourceValues {
  const settings = source.settings
  const values = {
    ...newSourceValues(),
    name: source.name,
    enabled: source.enabled,
    eventTypes: source.eventTypes,
  }
  switch (source.access) {
    case 'file':
      return { ...values, form: 'file', path: settings?.path ?? '' }
    case 'syslog': {
      const encrypted = settings?.protocol === 'tls'
      return {
        ...values,
        form: 'syslog',
        protocol: settings?.protocol || 'tls',
        port: String(settings?.port ?? ''),
        senders: (settings?.senders ?? []).join('\n'),
        certificateMode: encrypted ? 'keep' : 'create',
        certificate: settings?.certificate ?? '',
        clientAuthority: encrypted ? settings.caCertificate : '',
      }
    }
    default:
      return {
        ...values,
        form: 'crowdsec',
        access: source.access,
        url: settings?.url ?? '',
        machineId: settings?.machineId ?? '',
        caCertificate: settings?.caCertificate ?? '',
        allowPlainHttp: settings?.allowPlainHttp ?? false,
        intervalSeconds: String(settings?.intervalSeconds ?? 60),
      }
  }
}

export function sourceInput(values: SecuritySourceValues): SecuritySourceInput {
  const common = { name: values.name.trim(), enabled: values.enabled }
  if (values.form === 'file')
    return {
      ...common,
      type: 'suricata',
      access: 'file',
      settings: { path: values.path.trim(), eventTypes: values.eventTypes },
    }
  if (values.form === 'syslog') {
    const encrypted = values.protocol === 'tls'
    const created = encrypted && values.certificateMode === 'create'
    const pasted = encrypted && values.certificateMode === 'paste'
    return {
      ...common,
      type: 'suricata',
      access: 'syslog',
      settings: {
        protocol: values.protocol,
        port: Number(values.port),
        senders: sendersFromText(values.senders),
        eventTypes: values.eventTypes,
        ...(encrypted && {
          certificate: created ? '' : values.certificate.trim(),
          caCertificate: values.clientAuthority.trim(),
        }),
      },
      ...(created && { certificateName: values.certificateName.trim() }),
      ...(pasted && { secret: values.privateKey.trim() }),
    }
  }
  return {
    ...common,
    type: 'crowdsec',
    access: values.access,
    settings: {
      url: values.url.trim(),
      machineId: values.access === 'machine' ? values.machineId.trim() : '',
      caCertificate: values.caCertificate.trim(),
      allowPlainHttp: values.allowPlainHttp,
      intervalSeconds: Number(values.intervalSeconds),
    },
    ...(values.secret ? { secret: values.secret } : {}),
  }
}

/**
 * Whether the stored secret of a CrowdSec source still serves: never after a
 * change of address, access, login or authority (the server refuses it too).
 */
export function keepsSecret(source: SecuritySource, values: SecuritySourceValues): boolean {
  const before = source.settings
  const after = sourceInput(values)
  return (
    before !== null &&
    source.access === after.access &&
    before.url === after.settings.url?.replace(/\/+$/, '') &&
    before.machineId === after.settings.machineId &&
    before.caCertificate === after.settings.caCertificate
  )
}

/** What a source reads, as its administrator typed it. */
export function sourceTarget(settings: SecuritySourceSettings | null): string | null {
  if (!settings) return null
  if (settings.path) return settings.path
  if (settings.protocol)
    return `port ${settings.port}, depuis ${settings.senders.slice(0, 3).join(', ')}${settings.senders.length > 3 ? '…' : ''}`
  return settings.url
}

const expiringSoon = 30 * 86_400_000

/** Warns a month before the senders start refusing the certificate. */
export function certificateWarning(source: SecuritySource, now: Date): string | null {
  const expiry = source.certificateExpiresAt
  if (!expiry || source.lastError === 'certificate_expired') return null
  return Date.parse(expiry) - now.getTime() < expiringSoon
    ? `Le certificat expire le ${formatDate(expiry)}. Modifiez la source pour en créer un nouveau, puis copiez-le chez l’expéditeur.`
    : null
}

/** A link that saves the certificate, which also works without HTTPS. */
export function certificateDownload(certificate: string): string {
  return `data:application/x-pem-file,${encodeURIComponent(`${certificate.trim()}\n`)}`
}

// ---- Test of a source ----

/** What was tested, for the sentences of the steps. */
export type TestedSource = Pick<SecuritySourceInput, 'access' | 'settings'>

export type TestStepRow = {
  name: string
  status: SourceTestStep['status']
  detail: string
}

const stepNames: Record<SourceTestStep['name'], string> = {
  address: 'Adresse',
  certificate: 'Certificat',
  authentication: 'Authentification',
  read: 'Lecture',
  file: 'Fichier',
  permission: 'Droits',
  format: 'Format',
  port: 'Port',
  message: 'Premier message',
}

function stepDetail(step: SourceTestStep, test: SourceTest, tested: TestedSource): string {
  if (step.error) {
    const problem = sourceProblem(step.error.code, step.error.status)
    return `${problem.title}. ${problem.remedy}`
  }
  const failedBefore = test.steps
    .slice(0, test.steps.indexOf(step))
    .some((previous) => previous.status === 'failed')
  if (step.status === 'skipped')
    return step.name === 'certificate' && !failedBefore
      ? 'Sans objet : connexion HTTP.'
      : 'Non vérifiée.'
  const machine = tested.access === 'machine'
  switch (step.name) {
    case 'address':
      return 'CrowdSec répond.'
    case 'certificate':
      return test.certificateExpiresAt
        ? `Valable jusqu’au ${formatDate(test.certificateExpiresAt)}.`
        : 'Valide pour cette adresse.'
    case 'authentication':
      return machine ? 'Compte Machine accepté.' : 'Clé Bouncer acceptée.'
    case 'read': {
      const decisions = plural(test.decisions ?? 0, 'décision active', 'décisions actives')
      return machine
        ? `${plural(test.alerts ?? 0, 'alerte lue', 'alertes lues')} et ${decisions}.`
        : `${decisions}. Alertes non accessibles avec une clé Bouncer.`
    }
    case 'file':
      return 'Trouvé dans un dossier autorisé.'
    case 'permission':
      return 'MonoOps peut le lire.'
    case 'format':
      return test.lines
        ? `${plural(test.lines, 'événement EVE lu', 'événements EVE lus')} à la fin du fichier.`
        : 'Fichier vide pour l’instant : rien à vérifier.'
    case 'port':
      return `MonoOps peut écouter sur le port ${tested.settings.port}.`
    case 'message':
      return test.lastReceivedAt
        ? `Dernier message reçu le ${formatDateTime(test.lastReceivedAt)}.`
        : `Rien encore de ${(tested.settings.senders ?? []).join(', ')}. MonoOps écoute dès que la source est enregistrée.`
  }
}

export function testSteps(test: SourceTest, tested: TestedSource): TestStepRow[] {
  return test.steps.map((step) => ({
    name: stepNames[step.name],
    status: step.status,
    detail: stepDetail(step, test, tested),
  }))
}

/** "réussi", or the step that failed: "échec à l’étape 3 sur 4". */
export function testVerdict(test: SourceTest): string {
  const failed = test.steps.findIndex((step) => step.status === 'failed')
  if (failed >= 0) return `échec à l’étape ${failed + 1} sur ${test.steps.length}`
  if (!test.ok) return 'incomplet'
  return test.steps.some((step) => step.status === 'waiting') ? 'en attente' : 'réussi'
}

// ---- Preparation of the tool ----

export type Preparation = { title: string; text: string; command: string | null; note: string }

function crowdSecPreparation(access: CrowdSecAccess): Preparation {
  return access === 'machine'
    ? {
        title: 'Créer le compte dans CrowdSec',
        text: 'Sur la machine qui héberge la LAPI. La commande affiche l’identifiant et le mot de passe, sans toucher aux fichiers de CrowdSec :',
        command: 'sudo cscli machines add monoops --auto -f -',
        note: 'CrowdSec n’a pas de compte limité à la lecture : ce compte pourrait lever une décision. MonoOps ne le fait jamais.',
      }
    : {
        title: 'Créer la clé dans CrowdSec',
        text: 'Sur la machine qui héberge la LAPI :',
        command: 'sudo cscli bouncers add monoops',
        note: 'Une clé Bouncer ne donne accès qu’aux décisions, pas aux alertes.',
      }
}

/** What to do in the tool before adding the source. */
export function preparation(values: SecuritySourceValues): Preparation {
  switch (values.form) {
    case 'crowdsec':
      return crowdSecPreparation(values.access)
    case 'file':
      return {
        title: 'Donner accès au fichier',
        text: 'MonoOps ne tourne pas en root. Cette commande montre le propriétaire, le groupe et les droits du fichier :',
        command: `stat -c '%U %G %a' '${values.path.trim().replaceAll("'", "'\\''")}'`,
        note: 'Si le dernier chiffre est 4 ou plus, tout compte peut le lire. Sinon, ajoutez MonoOps au groupe affiché : le guide du module Sécurité donne la marche à suivre, avec et sans Docker.',
      }
    case 'syslog':
      return {
        title: 'Configurer l’expéditeur',
        text: `Faites envoyer les événements EVE par le pare-feu, rsyslog ou Suricata, au format RFC 5424 ou RFC 3164, vers cette machine, port ${values.port.trim() || '—'} en ${values.protocol.toUpperCase()}.`,
        command: null,
        note:
          values.protocol === 'tls'
            ? 'L’expéditeur doit faire confiance au certificat de MonoOps. Pour vérifier aussi l’expéditeur, donnez l’autorité de son certificat.'
            : 'Le message circule en clair, et une adresse d’expéditeur peut être imitée sur le réseau. Préférez TLS hors d’un réseau de confiance.',
      }
  }
}

/** "50 000 événements", with the separate limit of the records if any. */
export function retentionLimits(list: {
  sources: SecuritySource[]
  maxEvents: number
  maxRecords: number
}): string {
  const records = list.sources.some((source) => source.eventTypes.some((type) => type !== 'stats'))
  const events = `${formatCount(list.maxEvents)} événements`
  return records ? `${events}, plus ${formatCount(list.maxRecords)} relevés du trafic` : events
}
