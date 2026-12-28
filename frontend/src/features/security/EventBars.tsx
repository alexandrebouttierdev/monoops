import { useState } from 'react'
import { cn } from '../../lib/cn'
import { formatCount } from '../../lib/format'
import type { BarLevel, BarSeries, EventBar } from '../../lib/securityModule'
import { barFills } from './barLooks'

const names: Record<BarLevel, string> = {
  severe: 'Critique ou élevée',
  medium: 'Moyenne',
  other: 'Faible, information ou sans sévérité',
}

export function BarLegend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[12.5px] text-text-secondary">
      {(Object.keys(names) as BarLevel[]).map((level) => (
        <li key={level} className="flex items-center gap-[7px]">
          <span className={cn('h-[9px] w-[9px] rounded-xs', barFills[level])} aria-hidden="true" />
          {names[level]}
        </li>
      ))}
    </ul>
  )
}

function BarTooltip({
  bar,
  withoutSeverity,
  onRight,
}: {
  bar: EventBar
  withoutSeverity: boolean
  onRight: boolean
}) {
  return (
    <div
      className={cn(
        'pointer-events-none absolute top-1.5 z-10 flex flex-col gap-[3px] whitespace-nowrap rounded-md border border-line-strong bg-elevated px-2.5 py-2 text-xs shadow-overlay',
        onRight ? 'left-full ml-2' : 'right-full mr-2',
      )}
    >
      <span className="text-text-muted">{bar.period}</span>
      {bar.parts.length === 0 && <span className="text-text-secondary">Aucune alerte</span>}
      {bar.parts.map((part) => (
        <span key={part.level} className="flex items-center gap-2">
          <span className={cn('h-2 w-2 rounded-xs', barFills[part.level])} />
          <strong className="font-semibold text-text-primary">{formatCount(part.count)}</strong>
          <span className="text-text-secondary">
            {withoutSeverity ? 'sans sévérité' : names[part.level].toLowerCase()}
          </span>
        </span>
      ))}
    </div>
  )
}

/** Events per slot, one row and one scale per source: they are not added up. */
export function EventBars({
  series,
  ticks,
  compact = false,
}: {
  series: BarSeries[]
  ticks: string[]
  /** Height of the dashboard. */
  compact?: boolean
}) {
  const [hovered, setHovered] = useState<number | null>(null)
  const height = compact ? 'h-16' : 'h-16 sm:h-[92px]'
  return (
    <div className="flex flex-col gap-[18px]">
      {series.map((row) => (
        <div key={row.sourceId} className="flex flex-col gap-2">
          <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[13px]">
            <span className="font-semibold text-text-primary">{row.name}</span>
            <span className="text-text-secondary">{row.total}</span>
            {row.withoutSeverity && <span className="text-text-muted">sans sévérité</span>}
          </p>
          <div className="flex gap-2.5">
            <div
              className={cn('relative w-[30px] shrink-0 text-xs text-text-muted', height)}
              aria-hidden="true"
            >
              {row.max > 0 && (
                <span className="absolute -top-2 right-0">{formatCount(row.max)}</span>
              )}
              <span className="absolute -bottom-2 right-0">0</span>
            </div>
            <div
              role="img"
              aria-label={row.summary}
              onMouseLeave={() => setHovered(null)}
              className={cn(
                'flex min-w-0 flex-1 border-b border-t border-b-line-strong border-t-line',
                height,
              )}
            >
              {row.bars.map((bar, index) => (
                <div
                  key={bar.key}
                  onMouseEnter={() => setHovered(index)}
                  className={cn(
                    'relative flex min-w-0 flex-1 justify-center',
                    index === hovered && 'bg-elevated',
                  )}
                >
                  <div className="flex h-full w-[62%] max-w-5 flex-col justify-end gap-0.5">
                    {bar.parts.map((part) => (
                      <span
                        key={part.level}
                        className={cn('min-h-[3px] rounded-xs', barFills[part.level])}
                        style={{ height: `${part.share * 100}%` }}
                      />
                    ))}
                  </div>
                  {index === hovered && (
                    <BarTooltip
                      bar={bar}
                      withoutSeverity={row.withoutSeverity}
                      onRight={index < row.bars.length / 2}
                    />
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      ))}
      <div
        className="-mt-2.5 flex overflow-hidden pl-10 text-xs text-text-muted"
        aria-hidden="true"
      >
        {ticks.map((tick, index) => (
          <span
            key={tick + index}
            className={cn('flex-1 whitespace-nowrap', index % 2 === 1 && 'hidden sm:block')}
          >
            {tick}
          </span>
        ))}
      </div>
    </div>
  )
}
