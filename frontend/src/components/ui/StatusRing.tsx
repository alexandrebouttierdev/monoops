import { cn } from '../../lib/cn'

type StatusRingProps = {
  tone: 'success' | 'warning' | 'danger' | 'neutral'
  ring: 'live' | 'stale' | 'offline' | 'starting'
  className?: string
}

const lights: Record<StatusRingProps['tone'], string> = {
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-danger',
  neutral: 'text-text-muted',
}

const rings: Record<StatusRingProps['ring'], string> = {
  live: 'stroke-text-primary',
  stale: 'stroke-text-muted',
  offline: 'stroke-line-strong',
  starting: 'stroke-line-strong',
}

/**
 * The mark of MonoOps used as an instrument: the ring is the machine, solid
 * while its data is fresh; the light is its state. Decorative: the state is
 * always written next to it.
 */
export function StatusRing({ tone, ring, className }: StatusRingProps) {
  const hollow = ring === 'offline' || ring === 'starting'
  return (
    <svg
      viewBox="0 0 58 58"
      fill="none"
      aria-hidden="true"
      className={cn('h-[58px] w-[58px] shrink-0', className)}
    >
      <circle
        cx="29"
        cy="29"
        r="21"
        strokeWidth="8"
        strokeDasharray={ring === 'offline' ? '7 6' : undefined}
        className={cn('transition-colors duration-300', rings[ring])}
      />
      <circle cx="44" cy="14" r="10.5" className="fill-background" />
      <circle
        cx="44"
        cy="14"
        r="6.4"
        strokeWidth="1.6"
        className={cn(
          'stroke-current transition-colors duration-300',
          lights[tone],
          hollow ? 'fill-background' : 'fill-current',
        )}
      />
    </svg>
  )
}
