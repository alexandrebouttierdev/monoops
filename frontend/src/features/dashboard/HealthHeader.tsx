import { Link } from 'react-router-dom'
import { StatusRing } from '../../components/ui/StatusRing'
import { useHealthHeader } from './useHealthHeader'

/** The first thing read on the overview: is the machine well, and since when. */
export function HealthHeader() {
  const { health, facts, hostname, system, kernel } = useHealthHeader()
  return (
    <section
      aria-label="État général"
      className="flex flex-wrap items-center justify-between gap-x-10 gap-y-[22px] px-0.5 pb-1"
    >
      <div className="flex min-w-0 items-center gap-[18px]">
        <StatusRing tone={health.tone} ring={health.ring} />
        <div className="min-w-0 space-y-[3px]" role="status">
          <h1 className="text-balance text-[28px] font-semibold leading-[1.15] tracking-[-0.028em] text-text-primary">
            <span className="sr-only">Vue d'ensemble : </span>
            {health.title}
          </h1>
          <p className="text-sm text-text-secondary">{health.detail}</p>
          <p className="text-[13px] text-text-muted">
            <Link
              to="/host"
              className="font-mono text-text-primary underline-offset-4 hover:underline"
            >
              {hostname}
            </Link>
            , {system}
            {kernel && (
              <>
                , noyau <span className="font-mono">{kernel}</span>
              </>
            )}
          </p>
        </div>
      </div>
      <dl className="grid w-full grid-cols-2 gap-x-[30px] gap-y-3.5 sm:w-auto sm:grid-cols-[repeat(4,auto)]">
        {facts.map((fact) => (
          <div key={fact.label} className="flex min-w-0 flex-col gap-0.5">
            <dt className="truncate text-[12.5px] text-text-muted">{fact.label}</dt>
            <dd className="text-[17px] font-semibold tracking-[-0.015em] text-text-primary">
              {fact.value}
            </dd>
            <dd className="text-[12.5px] text-text-secondary">{fact.detail}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}
