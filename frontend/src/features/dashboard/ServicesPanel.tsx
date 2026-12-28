import { Link } from 'react-router-dom'
import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/ui/LoadingState'
import { Panel } from '../../components/ui/Panel'
import { StateBar } from '../../components/ui/StateBar'
import { StatusDot } from '../../components/ui/StatusDot'
import { PanelLink } from '../../components/ui/PanelLink'
import { useServicesPanel } from './useServicesPanel'

export function ServicesPanel({ className }: { className?: string }) {
  const { state, segments, unreadable, context, timers, failures, collectors } = useServicesPanel()
  return (
    <Panel
      title="Services système"
      level="section"
      context={context}
      className={className}
      actions={<PanelLink to="/services">Voir tout</PanelLink>}
    >
      {state.isError && (
        <ErrorState
          title="Services illisibles"
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {state.isLoading && <LoadingState label="Lecture des unités systemd…" rows={1} />}
      {unreadable && (
        <p className="rounded-md bg-inset px-3 py-2.5 text-[13px] text-text-secondary">
          Unités systemd : {unreadable.toLowerCase()}.
        </p>
      )}
      {segments && (
        <div className="space-y-2">
          <StateBar segments={segments} />
          <p className="text-[12.5px] text-text-muted">{timers}</p>
        </div>
      )}
      {failures.length > 0 && (
        <ul className="border-b border-line">
          {failures.map((unit) => (
            <li key={unit.name} className="border-t border-line">
              <Link
                to={unit.to}
                className="-mx-2 flex items-center gap-2.5 rounded-md px-2 py-2.5 text-[13px] transition-colors hover:bg-elevated/50"
              >
                <StatusDot tone="danger" />
                <span className="shrink-0 font-mono text-text-primary">{unit.name}</span>
                <span className="truncate text-text-muted">{unit.description}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <div className="mt-auto space-y-1.5 pt-1">
        <div className="flex items-baseline justify-between gap-3 text-[13px]">
          <h3 className="font-medium text-text-primary">Collecteurs</h3>
          <PanelLink to="/settings">Configurer</PanelLink>
        </div>
        <ul>
          {collectors.map((collector) => (
            <li
              key={collector.key}
              className="flex items-center justify-between gap-3 border-t border-line py-2 text-[13px]"
            >
              <span className="flex items-center gap-2.5 text-text-primary">
                <StatusDot tone={collector.tone} />
                {collector.name}
              </span>
              <span className="text-right text-text-muted">
                <span className="text-text-secondary">{collector.status}</span>, {collector.age}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  )
}
