import { Badge } from '../../components/ui/Badge'
import { ErrorState } from '../../components/ui/ErrorState'
import { InlineLoader } from '../../components/ui/LoadingState'
import { formatCount } from '../../lib/format'
import { PanelLink } from '../../components/ui/PanelLink'
import { useVulnerabilitiesSummary } from './useVulnerabilitiesSummary'

/** Known vulnerabilities of the system packages, from the last scan. */
export function VulnerabilitiesSummary() {
  const summary = useVulnerabilitiesSummary()
  return (
    <section
      aria-label="Vulnérabilités"
      className="flex min-w-0 flex-col gap-2.5 border-t border-line-strong py-4 text-[13px]"
    >
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-[14.5px] font-semibold tracking-[-0.01em] text-text-primary">
          Vulnérabilités
        </h2>
        {summary.status && (
          <Badge tone={summary.status.tone} dot>
            {summary.status.label}
          </Badge>
        )}
      </div>
      {summary.state.isLoading && <InlineLoader />}
      {summary.state.absent && <p className="text-text-secondary">{summary.state.absent}</p>}
      {summary.state.isError && !summary.state.absent && (
        <ErrorState message={summary.state.error.message} onRetry={summary.state.refetch} />
      )}
      {summary.empty === 'never' && <p className="text-text-secondary">Aucune analyse encore.</p>}
      {summary.empty === 'clean' && (
        <p className="text-success">Aucune vulnérabilité connue dans les paquets.</p>
      )}
      {summary.status?.failure && (
        <p className="text-danger" role="alert">
          Dernière analyse en échec ({summary.status.failure}).
        </p>
      )}
      {summary.counts.length > 0 && summary.empty !== 'never' && (
        <dl className="flex flex-wrap gap-x-[22px] gap-y-2">
          {summary.counts.map((count) => (
            <div key={count.severity} className="flex flex-col-reverse">
              <dt className="text-[12.5px] text-text-muted">{count.label}</dt>
              <dd className="text-xl font-semibold tracking-[-0.02em] text-text-primary">
                {formatCount(count.value)}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {summary.recent.length > 0 && (
        <ul className="space-y-1.5">
          {summary.recent.map((finding) => (
            <li key={finding.id} className="flex items-center justify-between gap-2">
              <span className="min-w-0 truncate">
                <span className="font-mono text-text-primary">{finding.vulnerabilityId}</span>
                <span className="text-text-muted">, {finding.package}</span>
              </span>
              <span className="flex shrink-0 items-center gap-2">
                <Badge tone={finding.severity.tone}>{finding.severity.label}</Badge>
                <span className="text-text-muted">{finding.found}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
      {!summary.state.absent && (
        <PanelLink to={summary.link} className="self-start">
          {summary.total > 0
            ? `Voir les ${formatCount(summary.total)} vulnérabilités`
            : 'Voir l’analyse'}
        </PanelLink>
      )}
    </section>
  )
}
