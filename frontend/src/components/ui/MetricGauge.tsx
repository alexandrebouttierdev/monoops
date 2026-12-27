import { useId } from 'react'
import { cn } from '../../lib/cn'
import {
  dialArc,
  dialCenter,
  dialOffset,
  dialSweep,
  dialTicks,
  dialZones,
  gaugeLevelLabel,
  type GaugeLevel,
  type GaugeThresholds,
} from '../../lib/gauge'

export type GaugeState = 'ok' | 'stale' | 'none'
export type GaugeTone = 'cpu' | 'ram' | 'net' | 'accent'

type MetricGaugeProps = {
  label: string
  /** Measured value, in the unit of `max`; null when nothing was measured. */
  value: number | null
  max?: number
  /** The value as shown in the centre, without its unit. */
  display: string
  unit: string
  /** One line under the value: what the percentage is made of. */
  caption?: string
  tone: GaugeTone
  level: GaugeLevel | null
  thresholds: GaugeThresholds
  state?: GaugeState
  className?: string
}

const toneText: Record<GaugeTone, string> = {
  cpu: 'text-cpu',
  ram: 'text-ram',
  net: 'text-net',
  accent: 'text-accent',
}

const levelText: Record<GaugeLevel, string> = {
  normal: 'text-text-muted',
  high: 'text-warning',
  critical: 'text-danger',
}

const levelFill: Record<GaugeLevel, string> = {
  normal: 'fill-success',
  high: 'fill-warning',
  critical: 'fill-danger',
}

const track = dialArc(80)
const scale = dialArc(92)
const ticks = dialTicks(69, 3.5, 6)

/**
 * The ring of MonoOps as a gauge: the arc is the measure, the light at its tip
 * the level, the thin outer scale the thresholds. The level is written too, so
 * that colour never carries it alone.
 */
export function MetricGauge({
  label,
  value,
  max = 100,
  display,
  unit,
  caption,
  tone,
  level,
  thresholds,
  state = 'ok',
  className,
}: MetricGaugeProps) {
  const gradient = useId()
  const measured = state !== 'none' && value !== null
  const stale = state === 'stale'
  const offset = measured ? dialOffset(value, max) : 0
  const zones = dialZones(thresholds, max)
  const levelLabel = !measured ? 'Indisponible' : stale ? 'Périmé' : gaugeLevelLabel(level)
  const arcTone = stale
    ? 'text-text-muted'
    : level === 'high' || level === 'critical'
      ? levelText[level]
      : toneText[tone]

  return (
    <div
      role="img"
      aria-label={
        measured
          ? `${label} : ${display} ${unit}${caption ? `, ${caption}` : ''}, ${levelLabel.toLowerCase()}`
          : `${label} : mesure indisponible`
      }
      className={cn('@container relative mx-auto aspect-[200/176] w-full max-w-56', className)}
    >
      <svg viewBox="0 0 200 176" fill="none" className="h-full w-full overflow-visible">
        <path d={scale} strokeWidth="2" className="stroke-line-strong" />
        {zones.high && (
          <path
            d={dialArc(92, ...zones.high)}
            strokeWidth="3"
            className={cn('stroke-warning', stale && 'opacity-30')}
          />
        )}
        {zones.critical && (
          <path
            d={dialArc(92, ...zones.critical)}
            strokeWidth="3"
            className={cn('stroke-danger', stale && 'opacity-30')}
          />
        )}
        <path d={ticks} strokeWidth="1" className="stroke-line-strong" />
        <path
          d={track}
          strokeWidth="13"
          strokeLinecap={measured ? 'round' : 'butt'}
          strokeDasharray={measured ? undefined : '2 7'}
          className="stroke-elevated"
        />
        {measured && (
          <g className={cn('transition-colors duration-300', arcTone, stale && 'opacity-60')}>
            <linearGradient id={gradient} x1="0" y1="1" x2="1" y2="0">
              <stop offset="0" stopColor="currentColor" stopOpacity="0.5" />
              <stop offset="0.7" stopColor="currentColor" />
            </linearGradient>
            {offset > 0 && (
              <path
                d={track}
                pathLength={dialSweep}
                stroke={`url(#${gradient})`}
                strokeWidth="13"
                strokeLinecap="round"
                strokeDasharray={`${offset} ${dialSweep * 2}`}
                className="transition-[stroke-dasharray] duration-[600ms] ease-dial"
              />
            )}
          </g>
        )}
        {measured && (
          <g
            style={{
              transform: `rotate(${offset}deg)`,
              transformOrigin: `${dialCenter}px ${dialCenter}px`,
            }}
            className="transition-transform duration-[600ms] ease-dial"
          >
            {/* Start of the dial: 135° on a radius of 80. */}
            <circle cx="43.43" cy="156.57" r="10.5" className="fill-card" />
            <circle
              cx="43.43"
              cy="156.57"
              r="6.2"
              strokeWidth={stale ? 2 : 0}
              className={
                stale ? 'fill-card stroke-text-muted' : level ? levelFill[level] : 'fill-text-muted'
              }
            />
          </g>
        )}
      </svg>
      <div
        className={cn(
          'absolute inset-x-0 top-[40%] flex flex-col items-center gap-1 @min-[180px]:top-[34%]',
          stale && 'text-text-muted',
        )}
      >
        <span className="flex items-baseline gap-[3px]">
          <span className="text-[27px] font-semibold leading-none tracking-[-0.035em] @min-[180px]:text-[40px]">
            {measured ? display : '—'}
          </span>
          {measured && (
            <span className="text-[13px] font-medium text-text-muted @min-[180px]:text-base">
              {unit}
            </span>
          )}
        </span>
        {caption && (
          <span className="hidden max-w-[62%] truncate text-[12.5px] text-text-secondary @min-[180px]:block">
            {caption}
          </span>
        )}
      </div>
      <span
        className={cn(
          'absolute inset-x-0 bottom-0 text-center text-xs font-medium @min-[180px]:text-[12.5px]',
          measured && !stale && level ? levelText[level] : 'text-text-muted',
        )}
      >
        {levelLabel}
      </span>
    </div>
  )
}
