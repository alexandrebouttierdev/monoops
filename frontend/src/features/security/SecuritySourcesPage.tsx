import { Pencil, Plus, Power, PowerOff, Trash2 } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { LinkButton } from '../../components/ui/LinkButton'
import { LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { NoSource } from './NoSource'
import { Notice } from './Notice'
import { SourceStateLabel } from './SourceStateLabel'
import { TestSteps } from './TestSteps'
import {
  useSecurityRetention,
  useSecuritySourcesPage,
  type SecuritySourceRow,
  type SecuritySourcesPageModel,
} from './useSecuritySourcesPage'

/** The security tools MonoOps reads, their state and their settings. */
export function SecuritySourcesPage() {
  const page = useSecuritySourcesPage()
  const { pendingDeletion } = page
  return (
    <div className="flex flex-col gap-5">
      {!page.empty && (
        <PageHeader
          title="Sources de sécurité"
          description="MonoOps lit ces outils, il ne les configure pas. Une source en panne n’arrête pas les autres."
          actions={
            page.canManage && (
              <LinkButton to="/security/sources/new" variant="primary">
                <Plus className="h-4 w-4" aria-hidden="true" />
                Ajouter une source
              </LinkButton>
            )
          }
        />
      )}
      {page.state.isLoading && <LoadingState label="Lecture des sources…" rows={2} />}
      {page.state.isError && (
        <ErrorState
          title="Sources illisibles"
          message={page.state.error.message}
          onRetry={page.state.refetch}
        />
      )}
      {page.empty && <NoSource canManage={page.canManage} />}
      {page.canManage && !page.secretsAvailable && (
        <Notice kind="danger">
          La clé du coffre est absente : MonoOps ne peut ni enregistrer ni lire le secret d’une
          source. Un fichier EVE et un port syslog en clair n’en ont pas besoin.
        </Notice>
      )}
      {page.actionError && (
        <p className="text-[13px] text-danger" role="alert">
          {page.actionError}
        </p>
      )}
      {pendingDeletion && (
        <section
          aria-label="Suppression d’une source"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-danger/40 bg-card px-5 py-4"
        >
          <p className="min-w-0 flex-[1_1_320px] text-text-primary">
            Supprimer la source « {pendingDeletion.name} » ? Tout ce qu’elle a apporté est effacé de
            MonoOps. Rien ne change dans {pendingDeletion.tool}.
          </p>
          <div className="flex gap-2">
            <Button size="sm" onClick={page.cancelDelete}>
              Annuler
            </Button>
            <Button
              size="sm"
              variant="danger"
              loading={page.isDeleting}
              onClick={page.confirmDelete}
            >
              Supprimer la source
            </Button>
          </div>
          {page.deleteError && (
            <p className="w-full text-[13px] text-danger" role="alert">
              {page.deleteError}
            </p>
          )}
        </section>
      )}
      {page.rows.length > 0 && (
        <ul className="rounded-xl border border-line bg-card">
          {page.rows.map((row) => (
            <SourceRow key={row.id} row={row} page={page} />
          ))}
        </ul>
      )}
      {page.retentionDays !== null && !page.empty && (
        <div className="grid gap-x-9 sm:grid-cols-2 xl:grid-cols-3">
          <Fact title="Conservation">
            <p>
              {page.retentionDays} jours ou {page.limits}, à la première limite atteinte.
            </p>
            {page.canManage && <RetentionField days={page.retentionDays} />}
          </Fact>
          <Fact title="Alertes">
            <p>
              Une règle prévient quand une source reste en erreur 10 minutes. Une autre, désactivée
              au départ, prévient d’un nombre d’événements. Aucun événement n’est envoyé un par un.
            </p>
          </Fact>
          <Fact title="Secrets">
            <p>
              Mots de passe, clés et clés privées : chiffrés sur le serveur et jamais renvoyés au
              navigateur. Changer l’adresse d’une source CrowdSec oblige à ressaisir le sien.
            </p>
          </Fact>
        </div>
      )}
    </div>
  )
}

function Fact({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-1.5 border-t border-line-strong px-0.5 py-4 text-pretty text-[13px] text-text-secondary">
      <h2 className="text-[14.5px] font-semibold text-text-primary">{title}</h2>
      {children}
    </section>
  )
}

function RetentionField({ days }: { days: number }) {
  const { register, error, isDirty, isSaving, saved, onSubmit } = useSecurityRetention(days)
  return (
    <form onSubmit={onSubmit} noValidate className="mt-1.5 flex flex-wrap items-center gap-2">
      <label htmlFor="securityRetentionDays">Conserver (jours)</label>
      <input
        id="securityRetentionDays"
        type="number"
        min={1}
        max={365}
        className="h-8 w-20 rounded-md border border-line bg-surface px-2.5 text-[13px] text-text-primary outline-none focus:border-accent"
        aria-invalid={error !== null}
        {...register('retentionDays', { valueAsNumber: true })}
      />
      <Button type="submit" size="sm" disabled={!isDirty} loading={isSaving}>
        Enregistrer
      </Button>
      {error && (
        <p className="w-full text-danger" role="alert">
          {error}
        </p>
      )}
      {saved && (
        <p className="w-full text-success" role="status">
          Durée enregistrée.
        </p>
      )}
    </form>
  )
}

function SourceRow({ row, page }: { row: SecuritySourceRow; page: SecuritySourcesPageModel }) {
  return (
    <li className="flex flex-col gap-3.5 border-t border-line px-4 py-[18px] first:border-t-0 sm:px-5">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <span className="flex min-w-0 flex-[3_1_200px] flex-col gap-0.5">
          <strong className="break-words text-[15px] font-semibold text-text-primary">
            {row.name}
          </strong>
          <span className="text-[13px] text-text-secondary">{row.kind}</span>
        </span>
        {row.target && (
          <span className="min-w-0 flex-[4_1_220px] break-all font-mono text-[12.5px]">
            {row.target}
          </span>
        )}
        <span className="flex flex-[2_1_140px] flex-col gap-0.5">
          <SourceStateLabel state={row.state} />
          <span className="text-[12.5px] text-text-muted">{row.state.detail}</span>
        </span>
        <span className="flex flex-[1_1_110px] flex-col gap-0.5">
          <strong className="font-semibold text-text-primary">{row.volume}</strong>
          <span className="text-[12.5px] text-text-muted">{row.volumeDetail}</span>
        </span>
        {page.canManage && (
          <span className="flex flex-wrap gap-2">
            <Button
              size="sm"
              loading={row.isTesting}
              disabled={page.isTesting}
              aria-label={`Tester la source ${row.name}`}
              onClick={() => page.test(row.id)}
            >
              Tester
            </Button>
            <LinkButton size="sm" to={`/security/sources/${row.id}`}>
              <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
              Modifier
              <span className="sr-only"> la source {row.name}</span>
            </LinkButton>
            <Button
              size="sm"
              disabled={page.isToggling}
              icon={
                row.enabled ? (
                  <PowerOff className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Power className="h-3.5 w-3.5" aria-hidden="true" />
                )
              }
              aria-label={`${row.enabled ? 'Désactiver' : 'Activer'} la source ${row.name}`}
              title={row.enabled ? 'Désactiver' : 'Activer'}
              onClick={() => page.toggle(row.id)}
            />
            <Button
              size="sm"
              icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
              aria-label={`Supprimer la source ${row.name}`}
              title="Supprimer"
              onClick={() => page.askDelete(row.id)}
            />
          </span>
        )}
      </div>
      {row.problem && (
        <Notice kind="danger">
          <strong className="font-semibold text-text-primary">{row.problem.title}</strong>
          <br />
          {row.problem.remedy}
        </Notice>
      )}
      {row.certificate && <Notice kind="warning">{row.certificate}</Notice>}
      {row.test && (
        <section
          aria-label={`Test de la source ${row.name}`}
          aria-live="polite"
          className="rounded-md bg-inset px-4 py-3"
        >
          <p className="pb-2.5 text-[13px] text-text-secondary">
            <strong className="font-semibold text-text-primary">Test</strong> {row.test.verdict}
          </p>
          {row.test.error && (
            <p className="text-[13px] text-danger" role="alert">
              {row.test.error}
            </p>
          )}
          <TestSteps steps={row.test.steps} />
        </section>
      )}
    </li>
  )
}
