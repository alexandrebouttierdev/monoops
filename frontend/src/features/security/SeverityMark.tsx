import { cn } from '../../lib/cn'
import type { SeverityLook } from '../../lib/securityModule'

const tones: Record<SeverityLook['tone'], string> = {
  danger: 'text-danger',
  warning: 'text-warning',
  info: 'text-info',
  neutral: 'text-text-muted',
}

/** Severity given by the tool: a mark and a word. No mark when it gives none. */
export function SeverityMark({ look, className }: { look: SeverityLook; className?: string }) {
  if (!look.known)
    return (
      <span className={cn('whitespace-nowrap text-[13px] text-text-muted', className)}>
        {look.label}
      </span>
    )
  return (
    <span
      className={cn(
        'inline-flex items-center gap-[7px] whitespace-nowrap text-[13px]',
        look.strong ? 'font-semibold text-danger' : 'text-text-secondary',
        className,
      )}
    >
      <span
        className={cn(
          'h-[9px] w-[9px] shrink-0 rounded-full border-2 border-current',
          look.filled && 'bg-current',
          tones[look.tone],
        )}
        aria-hidden="true"
      />
      {look.label}
    </span>
  )
}
