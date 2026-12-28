import { formatCount } from '../../lib/format'
import { PanelLink } from '../../components/ui/PanelLink'
import { useInterfacesSummary } from './useInterfacesSummary'

export function InterfacesSummary() {
  const { interfaces, hidden } = useInterfacesSummary()
  return (
    <section
      aria-label="Interfaces réseau"
      className="flex min-w-0 flex-col gap-2.5 border-t border-line-strong py-4 text-[13px]"
    >
      <div className="flex items-baseline justify-between gap-3">
        <h2 className="text-[14.5px] font-semibold tracking-[-0.01em] text-text-primary">
          Interfaces réseau
        </h2>
        <span className="text-text-muted">cumul depuis le démarrage</span>
      </div>
      {interfaces.length === 0 && (
        <p className="text-text-muted">Aucune interface réseau mesurée.</p>
      )}
      <ul className="space-y-2">
        {interfaces.map((entry) => (
          <li key={entry.name} className="flex flex-wrap justify-between gap-x-3">
            <span className="min-w-0 truncate font-mono text-text-primary">{entry.name}</span>
            <span className="text-text-secondary">
              {entry.total}
              <span className={entry.faulty ? 'text-warning-ink' : 'text-text-muted'}>
                , {entry.faults}
              </span>
            </span>
          </li>
        ))}
      </ul>
      <PanelLink to="/network" className="self-start">
        {hidden > 0 ? `${formatCount(hidden)} de plus dans Réseau` : 'Voir le réseau'}
      </PanelLink>
    </section>
  )
}
