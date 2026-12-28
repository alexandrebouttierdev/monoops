import { cn } from '../../lib/cn'
import type { SourceState } from '../../lib/securityModule'

const tones: Record<SourceState['tone'], string> = {
  success: 'border-success bg-success',
  warning: 'border-warning bg-warning',
  danger: 'border-danger bg-danger',
  accent: 'border-accent bg-accent',
  info: 'border-info bg-info',
  // A hollow mark: nothing is read.
  neutral: 'border-text-muted',
}

/** State of a source, or of the sources of a tool: a mark and a sentence. */
export function SourceStateLabel({ state, className }: { state: SourceState; className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-[7px] text-[13px] text-text-secondary',
        className,
      )}
    >
      <span
        className={cn('h-2 w-2 shrink-0 rounded-full border-2', tones[state.tone])}
        aria-hidden="true"
      />
      {state.label}
    </span>
  )
}
