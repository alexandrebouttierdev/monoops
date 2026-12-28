import { z } from 'zod'

// Bounds of API_CONTRACTS.md § 4.15; the server remains the reference.
const maxSenders = 16

/** An address the interface can tell the nature of; the server checks it whole. */
export function parseSourceUrl(value: string): URL | null {
  try {
    const url = new URL(value.trim())
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname ? url : null
  } catch {
    return null
  }
}

/** True when a login would cross a network in clear: HTTP outside this machine. */
export function crossesNetworkInClear(value: string): boolean {
  const url = parseSourceUrl(value)
  if (!url || url.protocol !== 'http:') return false
  return !(
    url.hostname === 'localhost' ||
    url.hostname === '[::1]' ||
    /^127\.\d+\.\d+\.\d+$/.test(url.hostname)
  )
}

const senderSchema = z.union([z.ipv4(), z.ipv6(), z.cidrv4(), z.cidrv6()])

/** Senders typed one per line, or separated by commas or spaces. */
export function sendersFromText(text: string): string[] {
  return text.split(/[\s,;]+/).filter((sender) => sender !== '')
}

const fields = z.object({
  /** What the source reads: it chooses the other fields. */
  form: z.enum(['crowdsec', 'file', 'syslog']),
  name: z.string().trim().min(1, 'Nom requis').max(100, 'Maximum 100 caractères'),
  enabled: z.boolean(),

  // CrowdSec
  access: z.enum(['machine', 'bouncer']),
  url: z.string().max(300, 'Maximum 300 caractères'),
  machineId: z.string().trim().max(255, 'Maximum 255 caractères'),
  secret: z.string().max(512, 'Maximum 512 caractères'),
  caCertificate: z.string().max(16_384, 'Maximum 16 Ko'),
  allowPlainHttp: z.boolean(),
  intervalSeconds: z.string(),

  // Suricata, file
  path: z.string().trim().max(512, 'Maximum 512 caractères'),

  // Suricata, syslog
  protocol: z.enum(['tls', 'tcp', 'udp']),
  port: z.string(),
  senders: z.string(),
  /** create: made by MonoOps; keep: the stored one, with its key. */
  certificateMode: z.enum(['create', 'paste', 'keep']),
  certificateName: z.string().trim().max(253, 'Maximum 253 caractères'),
  certificate: z.string().max(16_384, 'Maximum 16 Ko'),
  privateKey: z.string().max(16_384, 'Maximum 16 Ko'),
  clientAuthority: z.string().max(16_384, 'Maximum 16 Ko'),

  // Suricata
  eventTypes: z.array(z.enum(['anomaly', 'dns', 'http', 'tls', 'flow', 'stats'])),
})

export type SecuritySourceValues = z.infer<typeof fields>
export type SourceForm = SecuritySourceValues['form']

type Issue = (path: keyof SecuritySourceValues, message: string) => void

function checkCrowdSec(values: SecuritySourceValues, secretKept: boolean, issue: Issue) {
  if (parseSourceUrl(values.url) === null) issue('url', 'Adresse http:// ou https:// requise')
  if (values.access === 'machine' && !values.machineId) issue('machineId', 'Identifiant requis')
  if (!values.secret && !secretKept)
    issue('secret', values.access === 'machine' ? 'Mot de passe requis' : 'Clé requise')
  if (crossesNetworkInClear(values.url) && !values.allowPlainHttp)
    issue('allowPlainHttp', 'Confirmez, ou utilisez une adresse https://')
  if (values.caCertificate.trim() && parseSourceUrl(values.url)?.protocol !== 'https:')
    issue('caCertificate', 'Un certificat ne sert qu’avec une adresse https://')
  const seconds = Number(values.intervalSeconds)
  if (!Number.isInteger(seconds) || seconds < 30 || seconds > 3600)
    issue('intervalSeconds', 'Nombre entier de secondes, de 30 à 3 600')
}

function checkFile({ path }: SecuritySourceValues, directories: string[], issue: Issue) {
  const parts = path.split('/').slice(1)
  if (!path.startsWith('/') || parts.some((part) => ['', '.', '..'].includes(part)))
    issue('path', 'Chemin complet requis, sans « .. »')
  else if (directories.length > 0 && !directories.some((parent) => path.startsWith(`${parent}/`)))
    issue('path', `Fichier à choisir dans ${directories.join(' ou ')}`)
}

function checkSyslog(values: SecuritySourceValues, issue: Issue) {
  const port = Number(values.port)
  if (!Number.isInteger(port) || port < 1024 || port > 65_535) issue('port', 'Port de 1024 à 65535')
  const senders = sendersFromText(values.senders)
  if (senders.length === 0) issue('senders', 'Au moins une adresse')
  else if (senders.length > maxSenders) issue('senders', `${maxSenders} adresses au plus`)
  else {
    const unknown = senders.find((sender) => !senderSchema.safeParse(sender).success)
    if (unknown) issue('senders', `« ${unknown} » n’est ni une adresse IP ni une plage`)
    else if (senders.some((sender) => sender.endsWith('/0')))
      issue('senders', 'Une plage ne peut pas couvrir toutes les adresses')
  }
  if (values.protocol !== 'tls') return
  if (values.certificateMode === 'create' && !/^[a-z0-9.:-]+$/i.test(values.certificateName))
    issue('certificateName', 'Nom ou adresse IP requis, sans port')
  if (values.certificateMode === 'paste') {
    if (!values.certificate.trim()) issue('certificate', 'Certificat requis')
    if (!values.privateKey.trim()) issue('privateKey', 'Clé privée requise')
  }
}

/**
 * secretKept: the stored secret of a CrowdSec source still serves, an empty
 * field is accepted. directories: where an EVE file may be, if known.
 */
export function securitySourceSchema(options: {
  secretKept: (values: SecuritySourceValues) => boolean
  directories: string[]
}) {
  return fields.superRefine((values, ctx) => {
    const issue: Issue = (path, message) => ctx.addIssue({ code: 'custom', path: [path], message })
    if (values.form === 'crowdsec') checkCrowdSec(values, options.secretKept(values), issue)
    if (values.form === 'file') checkFile(values, options.directories, issue)
    if (values.form === 'syslog') checkSyslog(values, issue)
  })
}

export const securityRetentionSchema = z.object({
  retentionDays: z
    .number({ error: 'Nombre de jours requis' })
    .int('Nombre entier de jours')
    .min(1, 'Au moins 1 jour')
    .max(365, 'Au plus 365 jours'),
})

export type SecurityRetentionValues = z.infer<typeof securityRetentionSchema>
