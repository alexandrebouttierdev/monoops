import { Check, ExternalLink, Loader2, PackageCheck, RefreshCw } from 'lucide-react'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardHeader } from '../../components/ui/Card'
import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/ui/LoadingState'
import { cn } from '../../lib/cn'
import { formatDateTime, formatRelativeTime } from '../../lib/format'
import type { NoteLine, UpdateOutcome, UpdateStep } from '../../lib/updates'
import { useVersionCard, type VersionCardModel } from './useVersionCard'

const outcomeTones: Record<UpdateOutcome['tone'], string> = {
  success: 'border-success/30 bg-success/5',
  warning: 'border-warning/40 bg-warning/5',
  danger: 'border-danger/30 bg-danger/5',
}

/** Installed version, latest release and update from the interface. */
export function VersionCard() {
  const model = useVersionCard()

  return (
    <Card>
      <CardHeader
        title="Version"
        subtitle={
          model.checkedAt
            ? `Dernière vérification ${formatRelativeTime(model.checkedAt)}`
            : 'Mises à jour de MonoOps'
        }
        icon={<PackageCheck className="h-3.5 w-3.5" />}
        actions={
          model.canCheck && (
            <Button
              size="sm"
              icon={<RefreshCw className="h-3.5 w-3.5" />}
              loading={model.isChecking}
              onClick={model.check}
            >
              Vérifier maintenant
            </Button>
          )
        }
      />
      <CardBody className="space-y-4">
        {model.isLoading && <LoadingState label="Lecture de la version…" rows={1} />}
        {model.errorMessage && <ErrorState message={model.errorMessage} onRetry={model.retry} />}

        {model.summary && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <p className="text-lg font-semibold tracking-[-0.02em] text-text-primary">
              MonoOps {model.currentVersion}
            </p>
            <Badge tone={model.summary.tone}>{model.summary.label}</Badge>
          </div>
        )}
        {model.checkDisabled && (
          <p className="text-xs text-text-muted">
            La vérification quotidienne est désactivée dans la configuration du Manager (
            <code>update_check_enabled</code>).
          </p>
        )}
        {(model.checkError ?? model.checkFailure) && (
          <p className="text-xs text-danger" role="alert">
            {model.checkError ?? model.checkFailure}
          </p>
        )}

        {model.progress && <Progress progress={model.progress} />}
        {model.outcome && <Outcome outcome={model.outcome} />}
        {model.release && !model.progress && <NewRelease model={model} release={model.release} />}
      </CardBody>
    </Card>
  )
}

function NewRelease({
  model,
  release,
}: {
  model: VersionCardModel
  release: NonNullable<VersionCardModel['release']>
}) {
  return (
    <div className="space-y-3 border-t border-line pt-4">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 className="text-sm font-semibold text-text-primary">
          Nouveautés de la version {release.version}
        </h3>
        <p className="text-xs text-text-muted">
          Publiée le {formatDateTime(release.publishedAt)} ·{' '}
          <a
            href={release.url}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-text-secondary underline underline-offset-2 hover:text-text-primary"
          >
            Voir sur GitHub
            <ExternalLink className="h-3 w-3" aria-hidden="true" />
          </a>
        </p>
      </div>
      {model.notes.length > 0 && (
        <div
          className="max-h-64 space-y-1 overflow-y-auto break-words rounded-md border border-line/70 bg-surface/50 px-3 py-2.5 text-[13px] leading-relaxed text-text-secondary"
          tabIndex={0}
          role="region"
          aria-label={`Notes de la version ${release.version}`}
        >
          {model.notes.map((line, index) => (
            <NoteRow key={index} line={line} />
          ))}
        </div>
      )}

      {model.obstacle && (
        <div className="space-y-2">
          <p className="text-[13px] text-text-secondary">{model.obstacle.text}</p>
          {model.obstacle.command && (
            <div className="flex flex-wrap items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded-md bg-surface px-3 py-2 font-mono text-[13px] text-text-primary">
                {model.obstacle.command}
              </code>
              {model.canCopy && (
                <Button size="sm" onClick={model.copyCommand}>
                  {model.copied ? 'Copiée' : 'Copier la commande'}
                </Button>
              )}
            </div>
          )}
        </div>
      )}

      {model.canInstall && !model.confirming && (
        <Button size="sm" variant="primary" onClick={model.askConfirmation}>
          Mettre à jour vers {release.version}
        </Button>
      )}
      {model.confirming && <Confirmation model={model} release={release} />}
    </div>
  )
}

function NoteRow({ line }: { line: NoteLine }) {
  if (line.kind === 'heading') {
    return <p className="pt-2 font-medium text-text-primary first:pt-0">{line.text}</p>
  }
  if (line.kind === 'item') {
    return (
      <p className="flex gap-2">
        <span aria-hidden="true">•</span>
        <span className="min-w-0">{line.text}</span>
      </p>
    )
  }
  return <p>{line.text}</p>
}

function Confirmation({
  model,
  release,
}: {
  model: VersionCardModel
  release: NonNullable<VersionCardModel['release']>
}) {
  return (
    <form
      onSubmit={model.onConfirm}
      noValidate
      className="space-y-3 rounded-md border border-line bg-surface p-3"
    >
      <p className="text-[13px] text-text-secondary">
        MonoOps va s&apos;arrêter puis redémarrer : l&apos;interface et la collecte seront coupées
        pendant l&apos;installation. La version actuelle et la base sont copiées avant ; si la
        nouvelle version ne démarre pas, elles sont rétablies.
      </p>
      {release.major && (
        <div>
          <p className="mb-3 text-[13px] text-warning-ink">
            C&apos;est une version majeure : lisez ses notes, elle peut changer un comportement ou
            demander une action de votre part.
          </p>
          <label htmlFor="update-confirmation" className="mb-1.5 block text-xs text-text-secondary">
            Saisissez « {release.version} » pour confirmer
          </label>
          <input
            id="update-confirmation"
            autoComplete="off"
            aria-invalid={model.confirmationError !== null}
            className="h-9 w-full max-w-xs rounded-md border border-line bg-card px-3 font-mono text-sm text-text-primary outline-none focus:border-accent"
            {...model.register('confirmation')}
          />
          {model.confirmationError && (
            <p className="mt-1 text-xs text-danger" role="alert">
              {model.confirmationError}
            </p>
          )}
        </div>
      )}
      {model.requestError && (
        <p className="text-xs text-danger" role="alert">
          {model.requestError}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" variant="primary" loading={model.isRequesting}>
          Installer la version {release.version}
        </Button>
        <Button size="sm" onClick={model.cancel} disabled={model.isRequesting}>
          Annuler
        </Button>
      </div>
    </form>
  )
}

function Progress({ progress }: { progress: NonNullable<VersionCardModel['progress']> }) {
  return (
    <div className="space-y-3 border-t border-line pt-4">
      <h3 className="text-sm font-semibold text-text-primary">
        Installation de la version {progress.version}
      </h3>
      <ol className="space-y-2">
        {progress.steps.map((step) => (
          <li
            key={step.label}
            aria-current={step.state === 'current' ? 'step' : undefined}
            className={cn(
              'flex items-center gap-2.5 text-[13px]',
              step.state === 'pending' ? 'text-text-muted' : 'text-text-primary',
            )}
          >
            <StepIcon state={step.state} />
            {step.label}
          </li>
        ))}
      </ol>
      <p className="text-xs text-text-secondary" role="status">
        {progress.disconnected
          ? "MonoOps redémarre : la page reprendra dès qu'il répondra."
          : "Vous pouvez quitter cette page : l'installation continue sur la machine."}
      </p>
    </div>
  )
}

function StepIcon({ state }: { state: UpdateStep['state'] }) {
  if (state === 'done') {
    return (
      <>
        <Check className="h-4 w-4 shrink-0 text-success" aria-hidden="true" />
        <span className="sr-only">Terminé :</span>
      </>
    )
  }
  if (state === 'current') {
    return <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
  }
  return (
    <span className="flex h-4 w-4 shrink-0 items-center justify-center" aria-hidden="true">
      <span className="h-1.5 w-1.5 rounded-full bg-line-strong" />
    </span>
  )
}

function Outcome({ outcome }: { outcome: UpdateOutcome }) {
  return (
    <div
      className={cn('rounded-md border px-3 py-2.5', outcomeTones[outcome.tone])}
      role={outcome.tone === 'success' ? 'status' : 'alert'}
    >
      <p className="text-[13px] font-medium text-text-primary">{outcome.title}</p>
      {outcome.detail && (
        <p className="mt-0.5 break-words text-[13px] text-text-secondary">{outcome.detail}</p>
      )}
      {outcome.technical && (
        <p className="mt-1.5 break-words font-mono text-xs text-text-muted">{outcome.technical}</p>
      )}
    </div>
  )
}
