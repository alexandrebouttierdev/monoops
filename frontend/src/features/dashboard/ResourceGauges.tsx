import { Link } from 'react-router-dom'
import { MetricGauge } from '../../components/ui/MetricGauge'
import { cn } from '../../lib/cn'
import { useResourceGauges } from './useResourceGauges'

/** The instrument panel: one gauge per resource, on a single surface. */
export function ResourceGauges() {
  const gauges = useResourceGauges()
  return (
    <section
      aria-label="Ressources"
      className={cn(
        'grid divide-y divide-line rounded-2xl border border-line bg-card px-4 py-1 shadow-panel sm:grid-cols-2 sm:gap-x-2 sm:gap-y-7 sm:divide-y-0 sm:px-[18px] sm:pb-5 sm:pt-[26px]',
        gauges.length === 3 ? 'xl:grid-cols-3' : 'xl:grid-cols-4',
      )}
    >
      {gauges.map((gauge) => (
        <article
          key={gauge.key}
          className="grid grid-cols-[116px_minmax(0,1fr)] items-center gap-x-4 gap-y-1.5 py-3.5 sm:flex sm:flex-col sm:items-stretch sm:gap-3.5 sm:px-3.5 sm:py-0"
        >
          <div className="col-start-2 flex items-baseline justify-between gap-2 self-end sm:self-auto">
            <h2 className="text-[14.5px] font-semibold tracking-[-0.01em] text-text-primary">
              <Link to={gauge.to} className="underline-offset-4 hover:underline">
                {gauge.title}
              </Link>
            </h2>
            <span className="truncate text-[12.5px] text-text-muted">{gauge.context}</span>
          </div>
          <MetricGauge
            label={gauge.title}
            value={gauge.value}
            display={gauge.display}
            unit={gauge.unit}
            caption={gauge.caption}
            tone={gauge.tone}
            level={gauge.level}
            thresholds={gauge.thresholds}
            state={gauge.state}
            className="col-start-1 row-span-2 row-start-1 sm:row-auto"
          />
          <dl className="col-start-2 grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-[3px] self-start text-[12.5px] sm:gap-y-[5px] sm:self-auto sm:text-[13px]">
            {gauge.details.map((detail) => (
              <div key={detail.label} className="contents">
                <dt className="truncate text-text-muted" title={detail.label}>
                  {detail.label}
                </dt>
                <dd className="whitespace-nowrap text-right text-text-primary">{detail.value}</dd>
              </div>
            ))}
          </dl>
        </article>
      ))}
    </section>
  )
}
