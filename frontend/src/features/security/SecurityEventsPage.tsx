import { Search, SearchX, X } from 'lucide-react'
import { Button } from '../../components/ui/Button'
import { EmptyState } from '../../components/ui/EmptyState'
import { ErrorState } from '../../components/ui/ErrorState'
import { InlineLoader, LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { SearchField } from '../../components/ui/SearchField'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import { Select } from '../../components/ui/Select'
import { cn } from '../../lib/cn'
import { NoSource } from './NoSource'
import { SeverityMark } from './SeverityMark'
import { useSecurityEventsPage, type SecurityEventsPageModel } from './useSecurityEventsPage'

/** Every event of the security tools, with its filters and its detail. */
export function SecurityEventsPage() {
  const page = useSecurityEventsPage()
  if (page.hasSource === false)
    return (
      <div className="flex flex-col gap-5">
        <NoSource canManage={page.canManage} />
      </div>
    )
  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Événements de sécurité"
        description={`Ce que vos outils ont signalé, le plus récent d’abord.${page.retention ? ` Conservés ${page.retention} au plus.` : ''}`}
      />
      <div className={cn('flex flex-wrap items-center gap-2.5', page.detail && 'max-lg:hidden')}>
        <SearchField
          value={page.search}
          onChange={page.setSearch}
          placeholder="Adresse IP, signature, scénario"
          ariaLabel="Rechercher un événement"
          className="flex-[1_1_240px]"
        />
        {page.tools && (
          <SegmentedTabs
            options={page.tools}
            value={page.tool}
            onChange={page.setTool}
            ariaLabel="Outil"
          />
        )}
        {page.kinds && (
          <Select
            aria-label="Type"
            value={page.kind}
            onChange={(event) => page.setKind(event.target.value)}
          >
            {page.kinds.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </Select>
        )}
        <Select
          aria-label="Sévérité"
          value={page.severity}
          onChange={(event) => page.setSeverity(event.target.value)}
        >
          {page.severities.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Période"
          value={page.window}
          onChange={(event) => page.setWindow(event.target.value)}
        >
          {page.windows.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
      </div>
      {page.state.isError && (
        <ErrorState
          title={page.rows.length > 0 ? 'Événements non actualisés' : 'Événements illisibles'}
          message={page.state.error.message}
          onRetry={page.state.refetch}
        />
      )}
      <div
        className={cn(
          'grid items-start gap-4',
          page.detail && 'lg:grid-cols-[minmax(0,1fr)_minmax(320px,380px)]',
        )}
      >
        <div className={cn('min-w-0', page.detail && 'max-lg:hidden')}>
          <EventList page={page} />
        </div>
        {page.detail && <EventDetail detail={page.detail} />}
      </div>
    </div>
  )
}

function EventList({ page }: { page: SecurityEventsPageModel }) {
  if (page.state.isLoading) return <LoadingState label="Lecture des événements…" rows={4} />
  if (page.rows.length === 0 && page.state.isError) return null
  if (page.rows.length === 0)
    return (
      <EmptyState
        icon={SearchX}
        title={page.filtered ? 'Aucun événement ne correspond' : 'Aucun événement sur la période'}
        description={
          page.filtered
            ? 'Élargissez la période ou retirez un filtre.'
            : 'Vos outils n’ont rien signalé, ou n’ont pas encore pu être lus.'
        }
        action={
          page.filtered && (
            <Button size="sm" onClick={page.clearFilters}>
              Retirer les filtres
            </Button>
          )
        }
      />
    )
  return (
    <section
      aria-label="Liste des événements"
      className="overflow-hidden rounded-xl border border-line bg-card"
    >
      <ul>
        {page.rows.map((row) => (
          <li key={row.id} className="border-b border-line">
            <button
              type="button"
              aria-pressed={row.selected}
              onClick={() => page.open(row.id)}
              className={cn(
                'grid w-full grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-4 gap-y-1 px-4 py-[11px] text-left text-[13px] transition-colors hover:bg-elevated/60 sm:px-5 md:grid-cols-[104px_104px_minmax(0,1fr)_auto]',
                row.selected && 'bg-elevated hover:bg-elevated',
              )}
            >
              <time className="text-text-muted">{row.time}</time>
              <SeverityMark look={row.severity} />
              <span className="col-span-2 flex min-w-0 flex-col gap-0.5 md:col-span-1">
                <span className="break-words text-sm font-medium text-text-primary">
                  {row.title}
                </span>
                <span className="break-words text-text-secondary">{row.detail}</span>
              </span>
              <span className="col-span-2 break-all font-mono text-[12.5px] text-text-secondary md:col-span-1 md:text-right">
                {row.address}
              </span>
            </button>
          </li>
        ))}
      </ul>
      <div className="flex min-h-14 flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 text-[13px] text-text-muted sm:px-5">
        <span role="status">{page.count}</span>
        {page.hasMore && (
          <Button size="sm" loading={page.loadingMore} onClick={page.loadMore}>
            Charger la suite
          </Button>
        )}
      </div>
    </section>
  )
}

function EventDetail({ detail }: { detail: NonNullable<SecurityEventsPageModel['detail']> }) {
  const { state, event, close } = detail
  return (
    <section
      aria-label="Détail de l’événement"
      className="flex min-w-0 flex-col gap-4 rounded-xl border border-line bg-card px-4 py-4 sm:px-5 lg:sticky lg:top-20"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1.5">
          {event && (
            <>
              <SeverityMark look={event.severity} />
              <h2 className="break-words text-[17px] font-semibold tracking-[-0.02em] text-text-primary">
                {event.title}
              </h2>
            </>
          )}
          {state.isLoading && <InlineLoader label="Lecture de l’événement…" />}
        </div>
        <button
          type="button"
          onClick={close}
          aria-label="Fermer le détail"
          className="-mr-2 -mt-1.5 rounded-md p-2 text-text-secondary transition-colors hover:bg-elevated hover:text-text-primary"
        >
          <X className="h-[18px] w-[18px]" />
        </button>
      </div>
      {state.isError && (
        <ErrorState
          title="Événement illisible"
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {event && (
        <>
          <dl className="grid grid-cols-[104px_minmax(0,1fr)] gap-x-3 gap-y-[9px] text-[13px]">
            {event.fields.map((field) => (
              <div key={field.label} className="contents">
                <dt className="text-text-muted">{field.label}</dt>
                <dd
                  className={cn(
                    'break-words text-text-primary',
                    field.code && 'font-mono text-[12.5px]',
                  )}
                >
                  {field.value}
                </dd>
              </div>
            ))}
          </dl>
          {event.message && (
            <p className="break-words text-[13px] text-text-secondary">{event.message}</p>
          )}
          <p className="text-pretty rounded-md bg-inset px-3 py-2.5 text-[13px] text-text-secondary">
            {event.note}
          </p>
          <div className="border-t border-line pt-3.5">
            {event.raw === null ? (
              <p className="text-[12.5px] text-text-muted">
                Le JSON d’origine est réservé aux opérateurs et aux administrateurs.
              </p>
            ) : (
              <details>
                <summary className="cursor-pointer text-[13px] font-semibold text-text-primary">
                  JSON d’origine
                </summary>
                <pre
                  tabIndex={0}
                  className="mt-2.5 max-h-96 overflow-auto rounded-md bg-inset p-3 font-mono text-xs leading-relaxed text-text-secondary"
                >
                  {event.raw}
                </pre>
                <p className="mt-2 text-[12.5px] text-text-muted">{event.rawNote}</p>
              </details>
            )}
          </div>
          {event.sameAddress && (
            <Button
              size="sm"
              className="self-start"
              icon={<Search className="h-3.5 w-3.5" />}
              onClick={event.sameAddress}
            >
              Événements de cette adresse
            </Button>
          )}
        </>
      )}
    </section>
  )
}
