import { ArrowLeft, Check, Copy, Download } from 'lucide-react'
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
import { CrowdSecFields, EveFileFields, SyslogFields } from './SourceFields'
import { TestSteps } from './TestSteps'
import {
  useSecuritySourceForm,
  useSecuritySourcePage,
  type SecuritySourceFormModel,
  type SourceMachine,
} from './useSecuritySourcePage'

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
        title={page.isNew ? 'Ajouter une source' : 'Modifier la source'}
        description={
          page.isNew
            ? 'MonoOps lit, sans rien changer dans l’outil. Rien n’est enregistré tant que vous n’avez pas ajouté la source.'
            : 'MonoOps lit, sans rien changer dans l’outil. Les événements déjà lus sont conservés.'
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
              Un fichier EVE et un port syslog en clair n’en ont pas besoin.
            </Notice>
          )}
          {page.justAdded && page.source && (
            <Notice kind="info">
              Source ajoutée. Il reste à donner le certificat ci-dessous à l’expéditeur, qui refuse
              sinon la connexion.
            </Notice>
          )}
          {page.ready && (
            <SourceForm
              key={page.source?.id ?? 'new'}
              source={page.source}
              machine={page.machine}
            />
          )}
        </>
      )}
    </div>
  )
}

function SourceForm({
  source,
  machine,
}: {
  source: SecuritySource | null
  machine: SourceMachine
}) {
  const form = useSecuritySourceForm(source, machine)
  return (
    <>
      {form.forms && <SourceTypes form={form} />}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(320px,2fr)]">
        <form
          aria-label="Réglages de la source"
          onSubmit={form.onSubmit}
          noValidate
          autoComplete="off"
          className="flex min-w-0 flex-col gap-[18px] rounded-xl border border-line bg-card p-4 sm:p-5"
        >
          {form.form === 'crowdsec' && <CrowdSecFields form={form} />}
          {form.form === 'file' && <EveFileFields form={form} />}
          {form.form === 'syslog' && <SyslogFields form={form} />}

          <label className="flex items-center gap-2.5 text-[13px]">
            <input
              type="checkbox"
              className="h-4 w-4 accent-accent"
              {...form.register('enabled')}
            />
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
          <TestPanel form={form} />
          <PreparationPanel form={form} />
          <CertificatePanel form={form} />
        </div>
      </div>
    </>
  )
}

function SourceTypes({ form }: { form: SecuritySourceFormModel }) {
  return (
    <div
      role="group"
      aria-label="Type de source"
      className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
    >
      {form.forms?.map((option) => {
        const active = option.value === form.form
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            onClick={() => form.setForm(option.value)}
            className={cn(
              'flex items-start gap-3 rounded-lg border px-4 py-3.5 text-left transition-colors',
              active ? 'border-accent bg-elevated' : 'border-line bg-card hover:bg-elevated/60',
            )}
          >
            <span
              className={cn(
                'mt-0.5 h-4 w-4 shrink-0 rounded-full',
                active ? 'border-[5px] border-accent' : 'border border-line-strong',
              )}
              aria-hidden="true"
            />
            <span className="flex flex-col gap-[3px]">
              <strong className="font-semibold text-text-primary">{option.label}</strong>
              <span className="text-[13px] text-text-secondary">{option.hint}</span>
            </span>
          </button>
        )
      })}
    </div>
  )
}

function TestPanel({ form }: { form: SecuritySourceFormModel }) {
  return (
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
  )
}

function PreparationPanel({ form }: { form: SecuritySourceFormModel }) {
  const { title, text, command, note } = form.preparation
  return (
    <Panel title={title}>
      <p className="text-pretty text-[13px] text-text-secondary">{text}</p>
      {command && (
        <div className="flex items-center gap-2 rounded-md bg-inset py-1 pl-3 pr-1">
          <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap py-1.5 font-mono text-[12.5px]">
            {command}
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
      )}
      <p className="text-pretty text-[13px] text-text-muted">{note}</p>
    </Panel>
  )
}

function CertificatePanel({ form }: { form: SecuritySourceFormModel }) {
  const { certificate } = form
  if (!certificate) return null
  return (
    <Panel
      title="Certificat à donner à l’expéditeur"
      actions={
        <a
          href={certificate.download}
          download="monoops-syslog.pem"
          className="inline-flex items-center gap-1.5 text-[13px] text-text-secondary transition-colors hover:text-text-primary"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Télécharger
        </a>
      }
    >
      <p className="text-[13px] text-text-secondary">
        Valable jusqu’au {certificate.expires}. Il n’est pas secret : sa clé ne quitte pas cette
        machine.
      </p>
      <pre
        tabIndex={0}
        aria-label="Certificat"
        className="max-h-48 overflow-auto rounded-md bg-inset p-3 font-mono text-[11px] leading-relaxed text-text-secondary"
      >
        {certificate.text}
      </pre>
    </Panel>
  )
}
