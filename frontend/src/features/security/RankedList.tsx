import { Link } from 'react-router-dom'
import { cn } from '../../lib/cn'

type RankedListItem = {
  name: string
  value: string
  share: number
  /** Where the events of this name are. */
  to?: string
  /** A word beside the number. */
  detail?: string
}

/** A ranking with proportional bars; the number is always written. */
export function RankedList({
  items,
  plain = false,
}: {
  items: RankedListItem[]
  /** Names that are sentences, not addresses or identifiers. */
  plain?: boolean
}) {
  return (
    <ol className="flex flex-col gap-[11px]">
      {items.map((item) => (
        <li key={item.name} className="flex flex-col gap-[5px]">
          <span className="flex items-baseline justify-between gap-3">
            <span
              className={cn(
                'min-w-0 break-words',
                plain ? 'text-[13px]' : 'font-mono text-[12.5px]',
              )}
            >
              {item.to ? (
                <Link to={item.to} className="hover:underline">
                  {item.name}
                </Link>
              ) : (
                item.name
              )}
            </span>
            <span className="flex shrink-0 items-baseline gap-2.5 text-[13px]">
              {item.detail && <span className="text-text-muted">{item.detail}</span>}
              <strong className="font-semibold">{item.value}</strong>
            </span>
          </span>
          <span className="h-1 rounded-sm bg-elevated" aria-hidden="true">
            <span
              className="block h-1 rounded-sm bg-text-muted/70"
              style={{ width: `${item.share * 100}%` }}
            />
          </span>
        </li>
      ))}
    </ol>
  )
}
