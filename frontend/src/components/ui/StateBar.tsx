import { cn } from '../../lib/cn'
import type { StatusTone } from './StatusDot'

export type StateSegment = { key: string; label: string; count: number; tone: StatusTone }

const fills: Record<StatusTone, string> = {
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
  neutral: 'bg-line-strong',
  accent: 'bg-accent',
  info: 'bg-info',
}

/** How a set splits by state: one segment and one written count per state. */
export function StateBar({
  segments,
  className,
}: {
  segments: StateSegment[]
  className?: string
}) {
  // A state nobody is in keeps its written zero, but takes no colour.
  const drawn = segments.filter((segment) => segment.count > 0)
  return (
    <div className={cn('flex flex-col gap-2.5', className)}>
      <div className="flex h-2 gap-0.5 overflow-hidden rounded-full" aria-hidden="true">
        {drawn.map((segment) => (
          <span
            key={segment.key}
            className={cn('min-w-1.5', fills[segment.tone])}
            style={{ flexGrow: segment.count, flexBasis: 0 }}
          />
        ))}
      </div>
      <ul className="flex flex-wrap gap-x-5 gap-y-1 text-[13px] text-text-secondary">
        {segments.map((segment) => (
          <li key={segment.key} className="flex items-center gap-2">
            <span
              className={cn(
                'h-2 w-2 rounded-full',
                fills[segment.count > 0 ? segment.tone : 'neutral'],
              )}
              aria-hidden="true"
            />
            <span>
              <strong className="font-semibold text-text-primary">{segment.count}</strong>{' '}
              {segment.label}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}
