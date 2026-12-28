import { CircleAlert, Info, TriangleAlert } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '../../lib/cn'

const looks = {
  info: { icon: Info, tone: 'text-info' },
  warning: { icon: TriangleAlert, tone: 'text-warning' },
  danger: { icon: CircleAlert, tone: 'text-danger' },
}

/** A fact to know before reading the numbers under it. */
export function Notice({
  kind,
  action,
  className,
  children,
}: {
  kind: keyof typeof looks
  action?: ReactNode
  className?: string
  children: ReactNode
}) {
  const { icon: Icon, tone } = looks[kind]
  return (
    <div
      role="status"
      className={cn(
        'flex flex-wrap items-start gap-x-3.5 gap-y-2.5 rounded-lg border border-line bg-inset px-4 py-3 text-[13px] text-text-secondary',
        className,
      )}
    >
      <Icon className={cn('mt-px h-[17px] w-[17px] shrink-0', tone)} aria-hidden="true" />
      <div className="min-w-0 flex-[1_1_220px] text-pretty">{children}</div>
      {action}
    </div>
  )
}
