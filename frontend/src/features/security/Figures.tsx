import { cn } from '../../lib/cn'
import type { Figure } from '../../lib/securityModule'

/** Written numbers with what they count. Stale ones are greyed and dated. */
export function Figures({
  figures,
  stale,
  className,
}: {
  figures: Figure[]
  stale: boolean
  className?: string
}) {
  return (
    <dl
      className={cn(
        'grid grid-cols-[repeat(auto-fit,minmax(104px,1fr))] gap-x-[18px] gap-y-3.5',
        className,
      )}
    >
      {figures.map((figure) => (
        <div key={figure.label} className="flex flex-col gap-px">
          <dt className="text-[12.5px] text-text-muted">{figure.label}</dt>
          <dd
            className={cn(
              'text-[22px] font-semibold leading-snug tracking-[-0.025em]',
              stale ? 'text-text-muted' : 'text-text-primary',
            )}
          >
            {figure.value}
          </dd>
          <dd className="text-[12.5px] text-text-secondary">{figure.detail}</dd>
        </div>
      ))}
    </dl>
  )
}
