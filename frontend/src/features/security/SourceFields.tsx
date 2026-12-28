import type { ReactNode } from 'react'
import { Select } from '../../components/ui/Select'
import { cn } from '../../lib/cn'
import { Notice } from './Notice'
import type { SecuritySourceFormModel } from './useSecuritySourcePage'

const input =
  'h-[38px] w-full rounded-md border border-line-strong bg-inset px-[11px] text-[13.5px] text-text-primary outline-none focus:border-accent'
const grid = 'grid gap-x-4 gap-y-[18px] sm:grid-cols-2'

function Field({
  id,
  label,
  hint,
  error,
  className,
  children,
}: {
  id: string
  label: string
  hint: ReactNode
  error?: string
  className?: string
  children: ReactNode
}) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-1.5 text-[13px]', className)}>
      <label htmlFor={id} className="font-semibold text-text-primary">
        {label}
      </label>
      {children}
      {error ? (
        <p id={`${id}-note`} className="text-[12.5px] text-danger" role="alert">
          {error}
        </p>
      ) : (
        <p id={`${id}-note`} className="text-pretty text-[12.5px] text-text-muted">
          {hint}
        </p>
      )}
    </div>
  )
}

const describe = (id: string, error?: { message?: string }) => ({
  id,
  'aria-describedby': `${id}-note`,
  'aria-invalid': error !== undefined,
})

function PemArea({
  id,
  name,
  label,
  hint,
  form,
}: {
  id: string
  name: 'caCertificate' | 'certificate' | 'privateKey' | 'clientAuthority'
  label: string
  hint: string
  form: SecuritySourceFormModel
}) {
  const error = form.errors[name]
  return (
    <Field id={id} label={label} hint={hint} error={error?.message} className="sm:col-span-2">
      <textarea
        rows={4}
        spellCheck={false}
        placeholder={
          name === 'privateKey' ? '-----BEGIN PRIVATE KEY-----' : '-----BEGIN CERTIFICATE-----'
        }
        className={cn(input, 'h-auto py-2 font-mono text-xs')}
        {...describe(id, error)}
        {...form.register(name)}
      />
    </Field>
  )
}

function NameField({ form, placeholder }: { form: SecuritySourceFormModel; placeholder: string }) {
  const error = form.errors.name
  return (
    <Field
      id="sourceName"
      label="Nom"
      hint="Tel qu’il apparaîtra dans MonoOps."
      error={error?.message}
    >
      <input
        className={input}
        placeholder={placeholder}
        {...describe('sourceName', error)}
        {...form.register('name')}
      />
    </Field>
  )
}

const accesses = [
  { value: 'machine' as const, label: 'Compte Machine', hint: 'Alertes et décisions' },
  { value: 'bouncer' as const, label: 'Clé Bouncer', hint: 'Décisions seulement' },
]

/** Address and account of a CrowdSec Local API. */
export function CrowdSecFields({ form }: { form: SecuritySourceFormModel }) {
  const { register, errors, access } = form
  const machine = access === 'machine'
  return (
    <>
      <fieldset className="flex flex-col gap-2">
        <legend className="mb-2 text-[13px] font-semibold text-text-primary">Accès</legend>
        <div className="grid gap-2.5 sm:grid-cols-2">
          {accesses.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={access === option.value}
              onClick={() => form.setAccess(option.value)}
              className={cn(
                'flex flex-col gap-0.5 rounded-lg border px-[13px] py-[11px] text-left text-[13px] transition-colors',
                access === option.value
                  ? 'border-accent bg-elevated'
                  : 'border-line bg-card hover:bg-elevated/60',
              )}
            >
              <strong className="font-semibold text-text-primary">{option.label}</strong>
              <span className="text-text-secondary">{option.hint}</span>
            </button>
          ))}
        </div>
      </fieldset>
      <div className={grid}>
        <NameField form={form} placeholder="LAPI locale" />
        <Field
          id="sourceUrl"
          label="Adresse de la LAPI"
          hint="HTTPS conseillé hors de cette machine."
          error={errors.url?.message}
        >
          <input
            className={cn(input, 'font-mono')}
            inputMode="url"
            spellCheck={false}
            {...describe('sourceUrl', errors.url)}
            {...register('url')}
          />
        </Field>
        {machine && (
          <Field
            id="sourceMachine"
            label="Identifiant"
            hint="Celui du compte Machine."
            error={errors.machineId?.message}
          >
            <input
              className={cn(input, 'font-mono')}
              spellCheck={false}
              {...describe('sourceMachine', errors.machineId)}
              {...register('machineId')}
            />
          </Field>
        )}
        <Field
          id="sourceSecret"
          label={machine ? 'Mot de passe' : 'Clé Bouncer'}
          hint={
            form.secretKept
              ? 'Vide : le secret enregistré est gardé.'
              : `Jamais ${machine ? 'réaffiché' : 'réaffichée'} après l’enregistrement.`
          }
          error={errors.secret?.message}
        >
          <input
            type="password"
            className={input}
            autoComplete="new-password"
            placeholder={form.secretKept ? '••••••••••••' : undefined}
            {...describe('sourceSecret', errors.secret)}
            {...register('secret')}
          />
        </Field>
        <Field
          id="sourceInterval"
          label="Lecture toutes les (secondes)"
          hint="De 30 s à 1 h."
          error={errors.intervalSeconds?.message}
        >
          <input
            className={input}
            inputMode="numeric"
            {...describe('sourceInterval', errors.intervalSeconds)}
            {...register('intervalSeconds')}
          />
        </Field>
        {form.isHttps && (
          <PemArea
            id="sourceAuthority"
            name="caCertificate"
            label="Certificat de l’autorité (facultatif)"
            hint="Au format PEM, si la LAPI utilise une autorité privée. Il remplace alors celles du système."
            form={form}
          />
        )}
      </div>
      {form.inClear && (
        <Notice kind="warning">
          <strong className="font-semibold text-text-primary">Connexion non chiffrée.</strong>{' '}
          {machine ? 'Le mot de passe envoyé' : 'La clé envoyée'} à{' '}
          <span className="break-all font-mono text-[12.5px]">{form.inClear}</span> circulerait en
          clair sur le réseau. Préférez HTTPS si la LAPI le permet.
          <label className="mt-2.5 flex items-start gap-2.5 text-text-primary">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 shrink-0 accent-accent"
              {...register('allowPlainHttp')}
            />
            J’accepte que ce secret circule en clair sur mon réseau
          </label>
          {errors.allowPlainHttp && (
            <span className="mt-1 block text-danger" role="alert">
              {errors.allowPlainHttp.message}
            </span>
          )}
        </Notice>
      )}
    </>
  )
}

/** An EVE file of this machine. */
export function EveFileFields({ form }: { form: SecuritySourceFormModel }) {
  const { register, errors } = form
  return (
    <>
      {form.closed === 'file' && (
        <Notice kind="danger">
          La configuration de cette machine n’autorise aucun dossier. Indiquez-en un dans{' '}
          <code className="font-mono text-[12.5px]">security_eve_directories</code>, puis redémarrez
          MonoOps.
        </Notice>
      )}
      <div className={grid}>
        <NameField form={form} placeholder="Suricata local" />
        <Field
          id="sourcePath"
          label="Fichier EVE"
          hint={
            form.directories
              ? `Dossiers autorisés sur cette machine : ${form.directories}.`
              : 'Le chemin complet du fichier sur cette machine.'
          }
          error={errors.path?.message}
        >
          <input
            className={cn(input, 'font-mono')}
            spellCheck={false}
            {...describe('sourcePath', errors.path)}
            {...register('path')}
          />
        </Field>
      </div>
      <p className="text-pretty text-[13px] text-text-secondary">
        MonoOps commence à la fin du fichier : les événements déjà écrits ne sont pas repris. Il
        suit ensuite la rotation et reprend où il s’était arrêté.
      </p>
      <EventTypes form={form} />
    </>
  )
}

/** A port that receives the events of a firewall or of another machine. */
export function SyslogFields({ form }: { form: SecuritySourceFormModel }) {
  const { register, errors } = form
  return (
    <>
      {form.closed === 'syslog' && (
        <Notice kind="danger">
          La configuration de cette machine interdit d’ouvrir un port. Mettez{' '}
          <code className="font-mono text-[12.5px]">security_syslog_enabled</code> à{' '}
          <code className="font-mono text-[12.5px]">true</code>, puis redémarrez MonoOps.
        </Notice>
      )}
      <div className={grid}>
        <NameField form={form} placeholder="Pare-feu" />
        <Field
          id="sourceProtocol"
          label="Protocole"
          hint="TCP et UDP circulent en clair ; UDP peut perdre des messages."
        >
          <Select
            containerClassName="w-full"
            className="h-[38px] rounded-md border-line-strong bg-inset text-[13.5px]"
            {...describe('sourceProtocol')}
            {...register('protocol')}
          >
            {form.protocols.map((protocol) => (
              <option key={protocol.value} value={protocol.value}>
                {protocol.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          id="sourcePort"
          label="Port"
          hint="1024 au minimum, un port par source."
          error={errors.port?.message}
        >
          <input
            className={cn(input, 'font-mono')}
            inputMode="numeric"
            {...describe('sourcePort', errors.port)}
            {...register('port')}
          />
        </Field>
        <Field
          id="sourceSenders"
          label="Expéditeurs autorisés"
          hint="Obligatoire : une adresse ou une plage par ligne. Les autres sont refusées."
          error={errors.senders?.message}
        >
          <textarea
            rows={2}
            spellCheck={false}
            placeholder="192.0.2.1"
            className={cn(input, 'h-auto py-2 font-mono')}
            {...describe('sourceSenders', errors.senders)}
            {...register('senders')}
          />
        </Field>
      </div>
      {form.encrypted && <CertificateFields form={form} />}
      <EventTypes form={form} />
    </>
  )
}

function CertificateFields({ form }: { form: SecuritySourceFormModel }) {
  const { register, errors, certificateMode } = form
  return (
    <fieldset className="border-t border-line pt-4">
      <legend className="sr-only">Certificat présenté aux expéditeurs</legend>
      <div className={grid}>
        <Field
          id="sourceCertificateMode"
          label="Certificat présenté aux expéditeurs"
          hint="Sa clé privée reste sur cette machine, chiffrée."
        >
          <Select
            containerClassName="w-full"
            className="h-[38px] rounded-md border-line-strong bg-inset text-[13.5px]"
            {...describe('sourceCertificateMode')}
            {...register('certificateMode')}
          >
            {form.certificateModes.map((mode) => (
              <option key={mode.value} value={mode.value}>
                {mode.label}
              </option>
            ))}
          </Select>
        </Field>
        {certificateMode === 'create' && (
          <Field
            id="sourceCertificateName"
            label="Adresse de MonoOps vue par l’expéditeur"
            hint="Le nom ou l’adresse IP que vous saisirez dans le pare-feu."
            error={errors.certificateName?.message}
          >
            <input
              className={cn(input, 'font-mono')}
              spellCheck={false}
              {...describe('sourceCertificateName', errors.certificateName)}
              {...register('certificateName')}
            />
          </Field>
        )}
        {certificateMode === 'paste' && (
          <>
            <PemArea
              id="sourceCertificate"
              name="certificate"
              label="Certificat"
              hint="Au format PEM, suivi des autorités intermédiaires s’il y en a."
              form={form}
            />
            <PemArea
              id="sourcePrivateKey"
              name="privateKey"
              label="Clé privée"
              hint="Au format PEM, sans mot de passe. Jamais réaffichée après l’enregistrement."
              form={form}
            />
          </>
        )}
        <PemArea
          id="sourceClientAuthority"
          name="clientAuthority"
          label="Autorité des expéditeurs (facultatif)"
          hint="Seuls les expéditeurs qui présentent un certificat de cette autorité sont alors acceptés."
          form={form}
        />
      </div>
    </fieldset>
  )
}

function EventTypes({ form }: { form: SecuritySourceFormModel }) {
  return (
    <fieldset className="border-t border-line pt-4">
      <legend className="sr-only">Relevés du trafic à garder</legend>
      <p className="text-[13px] font-semibold text-text-primary">
        Relevés du trafic à garder (facultatif)
      </p>
      <p className="mt-1 text-pretty text-[12.5px] text-text-muted">
        Les alertes sont toujours lues. Ces relevés n’en sont pas : ils servent à comprendre un
        incident, et peuvent être très nombreux.
      </p>
      <div className="mt-3 grid gap-x-4 gap-y-2.5 sm:grid-cols-2 lg:grid-cols-3">
        {form.eventTypes.map((type) => (
          <label key={type.value} className="flex items-start gap-2.5 text-[13px]">
            <input
              type="checkbox"
              value={type.value}
              className="mt-0.5 h-4 w-4 shrink-0 accent-accent"
              {...form.register('eventTypes')}
            />
            <span className="flex flex-col">
              <span className="text-text-primary">{type.label}</span>
              <span className="text-[12.5px] text-text-muted">{type.hint}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
