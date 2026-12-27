import type { EChartsOption } from 'echarts'
import type { ReactNode } from 'react'
import type { LoadState } from '../../hooks/loadState'
import { Button } from '../ui/Button'
import { ErrorState } from '../ui/ErrorState'
import { Panel } from '../ui/Panel'
import { Chart } from './Chart'

export type ChartStat = {
  label: string
  value: string
  /** The main figure of the chart, usually the current one. */
  strong?: boolean
  /** Tone of the line this figure belongs to: doubles as the legend. */
  tone?: 'cpu' | 'ram' | 'net' | 'accent'
}

type MonitoringChartProps = {
  title: string
  context?: ReactNode
  stats: ChartStat[]
  /** Null while there is nothing to draw. */
  option: EChartsOption | null
  /** The chart said in one sentence, for who does not see it. */
  summary: string
  state: LoadState
  group?: string
  className?: string
}

const height = 204

const swatches: Record<NonNullable<ChartStat['tone']>, string> = {
  cpu: 'bg-cpu',
  ram: 'bg-ram',
  net: 'bg-net',
  accent: 'bg-accent',
}

/** A time chart with its figures, and what it shows when it has no data. */
export function MonitoringChart({
  title,
  context,
  stats,
  option,
  summary,
  state,
  group,
  className,
}: MonitoringChartProps) {
  return (
    <Panel
      title={title}
      context={context}
      className={className}
      actions={
        <dl className="flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-text-muted">
          {stats.map((stat) => (
            <div key={stat.label} className="flex items-center gap-1.5">
              <dt className="flex items-center gap-1.5">
                {stat.tone && (
                  <span className={`h-0.5 w-3 ${swatches[stat.tone]}`} aria-hidden="true" />
                )}
                {stat.label}
              </dt>
              <dd
                className={
                  stat.strong ? 'font-semibold text-text-primary' : 'font-medium text-text-primary'
                }
              >
                {stat.value}
              </dd>
            </div>
          ))}
        </dl>
      }
    >
      {state.isError && !option && (
        <ErrorState
          title="Historique illisible"
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {state.isError && option && (
        <p
          className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-warning"
          role="status"
        >
          Historique non actualisé : {state.error.message}
          <Button size="sm" variant="ghost" onClick={state.refetch}>
            Réessayer
          </Button>
        </p>
      )}
      {option && (
        <div role="img" aria-label={summary}>
          <Chart option={option} height={height} group={group} />
        </div>
      )}
      {!option && state.isLoading && (
        <div
          className="w-full animate-pulse rounded-md bg-elevated/50"
          style={{ height }}
          role="status"
          aria-label={`${title} : chargement de l’historique`}
        />
      )}
      {!option && !state.isLoading && !state.isError && (
        <p
          className="flex items-center justify-center rounded-md bg-inset px-4 text-center text-[13px] text-text-muted"
          style={{ height }}
        >
          Aucune mesure sur cette période.
        </p>
      )}
    </Panel>
  )
}
