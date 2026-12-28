import { ArrowRight } from 'lucide-react'
import { Link } from 'react-router-dom'
import type { EventRow } from '../../lib/securityModule'
import { SeverityMark } from './SeverityMark'

/** The last critical and high events: how grave, what, from where to where. */
export function SeriousEvents({ rows }: { rows: EventRow[] }) {
  return (
    <ol>
      {rows.map((row) => (
        <li key={row.id} className="border-t border-line">
          <Link
            to={`/security/events?event=${row.id}`}
            className="-mx-2 flex flex-col gap-1 rounded-md px-2 py-[11px] transition-colors hover:bg-elevated/50"
          >
            <span className="flex items-center justify-between gap-3.5">
              <SeverityMark look={row.severity} />
              <time className="text-[13px] text-text-muted">{row.time}</time>
            </span>
            <span className="break-words font-medium text-text-primary">{row.title}</span>
            <span className="flex flex-wrap items-center gap-x-2 break-all font-mono text-[12.5px] text-text-secondary">
              {row.address}
              {row.target && (
                <>
                  <ArrowRight className="h-3 w-3 shrink-0" aria-label="vers" />
                  {row.target}
                </>
              )}
            </span>
          </Link>
        </li>
      ))}
    </ol>
  )
}
