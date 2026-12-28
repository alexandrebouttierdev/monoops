import { ArrowLeft, Check, Copy } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { LinkButton } from '../../components/ui/LinkButton'
import { LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import type { SecuritySource } from '../../lib/api/securityModule'
import { cn } from '../../lib/cn'
import { Notice } from './Notice'
import { TestSteps } from './TestSteps'
import { useSecuritySourceForm, useSecuritySourcePage } from './useSecuritySourcePage'

/** Adds a source or changes one, with a test before anything is stored. */
export function SecuritySourcePage() {
  const page = useSecuritySourcePage()
  return (
    <div className="flex flex-col gap-5">
      <Link
        to="/security/sources"
        className="inline-flex items-center gap-1.5 self-start text-[13px] text-text-secondary transition-colors hover:text-text-primary"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Sources
      </Link>
      <PageHeader
        title={page.isNew ? 'Ajouter une source CrowdSec' : 'Modifier la source'}
        description={
          page.isNew
            ? 'MonoOps se connecte en lecture seule. Rien n’est enregistré tant que vous n’avez pas ajouté la source.'
            : 'MonoOps se connecte en lecture seule. Les événements déjà lus sont conservés.'
        }
      />
      {!page.canManage && (
        <ErrorState
          title="Réservé aux administrateurs"
          message="Votre rôle permet de voir les sources, pas de les modifier."
        />
      )}
      {page.canManage && (
        <>
          {!page.ready && page.state.isLoading && (
            <LoadingState label="Lecture de la source…" rows={2} />
          )}
          {!page.ready && page.state.isError && (
            <ErrorState message={page.state.error.message} onRetry={page.state.refetch} />
          )}
          {page.missing && (
            <ErrorState title="Source introuvable" message="Cette source n’existe pas ou plus." />
          )}
          {!page.secretsAvailable && (
            <Notice kind="danger">
              La clé du coffre est absente : MonoOps ne peut pas enregistrer le secret d’une source.
            </Notice>
          )}
          {page.ready && <SourceForm key={page.source?.id ?? 'new'} source={page.source} />}
        </>
      )}
    </div>
  )
}

const input =
  'h-[38px] w-full rounded-md border border-line-strong bg-inset px-[11px] text-[13.5px] text-text-primary outline-none focus:border-accent'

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
        <p id={`${id}-note`} className="text-[12.5px] text-text-muted">
          {hint}
        </p>
      )}
    </div>
  )
}

const accesses = [
  { value: 'machine' as const, label: 'Compte Machine', hint: 'Alertes et décisions' },
  { value: 'bouncer' as const, label: 'Clé Bouncer', hint: 'Décisions seulement' },
]

function SourceForm({ source }: { source: SecuritySource | null }) {
  const form = useSecuritySourceForm(source)
  const { register, errors, access } = form
  const machine = access === 'machine'
  const describe = (id: string, error?: { message?: string }) => ({
    id,
    'aria-describedby': `${id}-note`,
    'aria-invalid': error !== undefined,
  })
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(320px,2fr)]">
      <form
        aria-label="Réglages de la source"
        onSubmit={form.onSubmit}
        noValidate
        autoComplete="off"
        className="flex min-w-0 flex-col gap-[18px] rounded-xl border border-line bg-card p-4 sm:p-5"
      >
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

        <div className="grid gap-x-4 gap-y-[18px] sm:grid-cols-2">
          <Field
            id="sourceName"
            label="Nom"
            hint="Tel qu’il apparaîtra dans MonoOps."
            error={errors.name?.message}
          >
            <input
              className={input}
              placeholder="LAPI locale"
              {...describe('sourceName', errors.name)}
              {...register('name')}
            />
          </Field>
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
            <Field
              id="sourceAuthority"
              label="Certificat de l’autorité (facultatif)"
              hint="Au format PEM, si la LAPI utilise une autorité privée. Il remplace alors celles du système."
              error={errors.caCertificate?.message}
              className="sm:col-span-2"
            >
              <textarea
                rows={4}
                spellCheck={false}
                placeholder="-----BEGIN CERTIFICATE-----"
                className={cn(input, 'h-auto py-2 font-mono text-xs')}
                {...describe('sourceAuthority', errors.caCertificate)}
                {...register('caCertificate')}
              />
            </Field>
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
                className="mt-0.5 h-4 w-4 accent-accent"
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

        <label className="flex items-center gap-2.5 text-[13px]">
          <input type="checkbox" className="h-4 w-4 accent-accent" {...register('enabled')} />
          Lire cette source dès l’enregistrement
        </label>

        {form.saveError && (
          <p className="text-[13px] text-danger" role="alert">
            {form.saveError}
          </p>
        )}
        <div className="flex flex-wrap gap-2.5 border-t border-line pt-4">
          <Button loading={form.isTesting} onClick={form.onTest}>
            {form.test ? 'Tester à nouveau' : 'Tester'}
          </Button>
          <Button type="submit" variant="primary" loading={form.isSaving}>
            {source ? 'Enregistrer' : 'Ajouter la source'}
          </Button>
          <LinkButton to="/security/sources" variant="ghost">
            Annuler
          </LinkButton>
        </div>
      </form>

      <div className="flex min-w-0 flex-col gap-4">
        <Panel
          title="Test"
          level="section"
          actions={
            <span className="text-[13px] text-text-muted">
              {form.isTesting ? 'en cours…' : (form.test?.verdict ?? 'pas encore lancé')}
            </span>
          }
        >
          <div aria-live="polite">
            {form.testError && (
              <p className="text-[13px] text-danger" role="alert">
                {form.testError}
              </p>
            )}
            {form.test && <TestSteps steps={form.test.steps} />}
            {!form.test && !form.testError && (
              <p className="text-pretty rounded-md bg-inset px-4 py-[22px] text-center text-[13px] text-text-secondary">
                {form.testOutdated
                  ? 'Les réglages ont changé depuis le dernier test.'
                  : 'Testez la source pour vérifier chaque étape séparément.'}
              </p>
            )}
          </div>
        </Panel>
        <Panel title={form.preparation.title}>
          <p className="text-pretty text-[13px] text-text-secondary">{form.preparation.text}</p>
          <div className="flex items-center gap-2 rounded-md bg-inset py-1 pl-3 pr-1">
            <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap py-1.5 font-mono text-[12.5px]">
              {form.preparation.command}
            </code>
            {form.canCopy && (
              <button
                type="button"
                onClick={form.copyCommand}
                aria-label="Copier la commande"
                className="rounded-md p-2 text-text-secondary transition-colors hover:text-text-primary"
              >
                {form.copied ? (
                  <Check className="h-4 w-4 text-success" />
                ) : (
                  <Copy className="h-4 w-4" />
                )}
              </button>
            )}
          </div>
          <p className="text-pretty text-[13px] text-text-muted">{form.preparation.note}</p>
        </Panel>
      </div>
    </div>
  )
}
