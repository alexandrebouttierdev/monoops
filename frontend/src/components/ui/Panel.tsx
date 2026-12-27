import type { ReactNode } from 'react'
import { cn } from '../../lib/cn'

type PanelProps = {
  title: string
  /** Short context next to the title: an interface, a resolution. */
  context?: ReactNode
  actions?: ReactNode
  /** `section` opens a part of the page, `block` is one of its elements. */
  level?: 'section' | 'block'
  className?: string
  children: ReactNode
}

/** A titled surface of the overview: the title sits on it, without a rule. */
export function Panel({
  title,
  context,
  actions,
  level = 'block',
  className,
  children,
}: PanelProps) {
  const Heading = level === 'section' ? 'h2' : 'h3'
  return (
    <section
      aria-label={title}
      className={cn(
        'flex min-w-0 flex-col gap-4 rounded-xl border border-line bg-card px-4 py-4 sm:px-5',
        className,
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
        <div className="flex min-w-0 items-baseline gap-2.5">
          <Heading
            className={cn(
              'truncate font-semibold text-text-primary',
              level === 'section'
                ? 'text-lg tracking-[-0.02em]'
                : 'text-[14.5px] tracking-[-0.01em]',
            )}
          >
            {title}
          </Heading>
          {typeof context === 'string' ? (
            <span className="truncate text-[13px] text-text-muted">{context}</span>
          ) : (
            context
          )}
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}
