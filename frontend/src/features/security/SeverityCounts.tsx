import { cn } from '../../lib/cn'
import { barFills } from './barLooks'
import type { SeveritySplit } from '../../lib/suricata'
import { SeverityMark } from './SeverityMark'

/** Alerts per severity: a written number each, then their proportions. */
export function SeverityCounts({
  split,
  stale = false,
}: {
  split: SeveritySplit
  stale?: boolean
}) {
  return (
    <div className="flex flex-col gap-4">
      <dl className="grid grid-cols-[repeat(auto-fit,minmax(82px,1fr))] gap-3">
        {split.counts.map((count) => (
          <div key={count.severity} className="flex flex-col-reverse gap-0.5">
            <dt>
              <SeverityMark look={count.look} />
            </dt>
            <dd
              className={cn(
                'text-xl font-semibold tracking-[-0.02em]',
                stale ? 'text-text-muted' : 'text-text-primary',
              )}
            >
              {count.value}
            </dd>
          </div>
        ))}
      </dl>
      {split.parts.length > 0 && (
        <div role="img" aria-label={split.summary} className="flex h-2 gap-0.5">
          {split.parts.map((part) => (
            <span
              key={part.level}
              className={cn('min-w-1 rounded-[3px]', barFills[part.level])}
              style={{ flexGrow: part.count, flexBasis: 0 }}
            />
          ))}
        </div>
      )}
    </div>
  )
}
