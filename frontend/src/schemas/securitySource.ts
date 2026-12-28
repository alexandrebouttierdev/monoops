import { z } from 'zod'

// Bounds of API_CONTRACTS.md § 4.15; the server remains the reference.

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

const fields = z.object({
  name: z.string().trim().min(1, 'Nom requis').max(100, 'Maximum 100 caractères'),
  access: z.enum(['machine', 'bouncer']),
  url: z
    .string()
    .max(300, 'Maximum 300 caractères')
    .refine((value) => parseSourceUrl(value) !== null, 'Adresse http:// ou https:// requise'),
  machineId: z.string().trim().max(255, 'Maximum 255 caractères'),
  secret: z.string().max(512, 'Maximum 512 caractères'),
  caCertificate: z.string().max(16_384, 'Maximum 16 Ko'),
  allowPlainHttp: z.boolean(),
  intervalSeconds: z.string(),
  enabled: z.boolean(),
})

export type SecuritySourceValues = z.infer<typeof fields>

/** secretKept: the stored secret still serves, an empty field is accepted. */
export function securitySourceSchema(secretKept: (values: SecuritySourceValues) => boolean) {
  return fields.superRefine((values, ctx) => {
    const issue = (path: keyof SecuritySourceValues, message: string) =>
      ctx.addIssue({ code: 'custom', path: [path], message })
    if (values.access === 'machine' && !values.machineId) issue('machineId', 'Identifiant requis')
    if (!values.secret && !secretKept(values))
      issue('secret', values.access === 'machine' ? 'Mot de passe requis' : 'Clé requise')
    if (crossesNetworkInClear(values.url) && !values.allowPlainHttp)
      issue('allowPlainHttp', 'Confirmez, ou utilisez une adresse https://')
    if (values.caCertificate.trim() && parseSourceUrl(values.url)?.protocol !== 'https:')
      issue('caCertificate', 'Un certificat ne sert qu’avec une adresse https://')
    const seconds = Number(values.intervalSeconds)
    if (!Number.isInteger(seconds) || seconds < 30 || seconds > 3600)
      issue('intervalSeconds', 'Nombre entier de secondes, de 30 à 3 600')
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
