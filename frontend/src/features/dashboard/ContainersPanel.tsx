import { ChevronRight } from 'lucide-react'
import { Link } from 'react-router-dom'
import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/ui/LoadingState'
import { Panel } from '../../components/ui/Panel'
import { StateBar } from '../../components/ui/StateBar'
import { StatusDot } from '../../components/ui/StatusDot'
import { cn } from '../../lib/cn'
import { formatCount } from '../../lib/format'
import { PanelLink } from '../../components/ui/PanelLink'
import { useContainersPanel } from './useContainersPanel'

/** The state of the Docker containers: the split first, then each of them. */
export function ContainersPanel() {
  const { state, known, starting, outdated, segments, context, rows, hidden } = useContainersPanel()
  return (
    <Panel
      title="Conteneurs Docker"
      level="section"
      context={context}
      actions={<PanelLink to="/containers">Voir tout</PanelLink>}
    >
      {state.isError && (
        <ErrorState
          title={known ? 'États non actualisés' : 'Conteneurs illisibles'}
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {outdated && (
        <p
          className="rounded-md bg-warning/12 px-3 py-2 text-[13px] text-warning-ink"
          role="status"
        >
          {outdated}
        </p>
      )}
      {state.isLoading && <LoadingState label="Lecture des conteneurs…" rows={2} />}
      {known && rows.length === 0 && !outdated && (
        <p className="rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-muted">
          {starting ? 'Première lecture de Docker en cours.' : 'Aucun conteneur sur cette machine.'}
        </p>
      )}
      {rows.length > 0 && (
        <>
          <StateBar segments={segments} className={cn(outdated && 'opacity-60')} />
          <ul className={cn('border-b border-line', outdated && 'opacity-60')}>
            {rows.map((row) => (
              <li key={row.id} className="border-t border-line">
                <Link
                  to={row.to}
                  className="group -mx-2 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-0.5 rounded-md px-2 py-2.5 text-[13px] transition-colors hover:bg-elevated/50 md:grid-cols-[minmax(0,1.1fr)_minmax(0,1.3fr)_minmax(0,1.4fr)_100px_130px_16px]"
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <StatusDot tone={row.tone} />
                    <span className="truncate font-mono text-text-primary">{row.name}</span>
                  </span>
                  <span className="hidden truncate text-text-muted md:block">{row.image}</span>
                  <span
                    className={cn(
                      'justify-self-end truncate md:justify-self-start',
                      row.attention ? 'font-medium text-text-primary' : 'text-text-secondary',
                    )}
                  >
                    {row.state}
                    {row.detail && (
                      <span
                        className={cn(
                          'font-normal text-text-muted sm:inline',
                          // A problem is spelled out on a phone too.
                          row.attention ? 'block text-right' : 'hidden',
                        )}
                      >
                        <span className="hidden sm:inline">, </span>
                        {row.detail}
                      </span>
                    )}
                  </span>
                  <span className="hidden text-right text-text-secondary md:block">
                    <span className="sr-only">En marche depuis </span>
                    {row.uptime}
                  </span>
                  <span className="hidden text-right text-text-muted md:block">{row.restarts}</span>
                  <ChevronRight
                    className="hidden h-4 w-4 text-text-muted transition-colors group-hover:text-text-primary md:block"
                    aria-hidden="true"
                  />
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
      {rows.length > 0 && (
        <p className="text-[12.5px] text-text-muted">
          {hidden > 0 &&
            `${formatCount(hidden)} autre${hidden > 1 ? 's' : ''} conteneur${hidden > 1 ? 's' : ''} dans la liste complète. `}
          Lecture seule : aucune action Docker n’est proposée ici.
        </p>
      )}
    </Panel>
  )
}
