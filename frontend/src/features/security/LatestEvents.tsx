import { Link } from 'react-router-dom'
import type { EventRow } from '../../lib/securityModule'
import { SeverityMark } from './SeverityMark'

/** The last events, each a link to its detail. */
export function LatestEvents({ rows, empty }: { rows: EventRow[]; empty: string }) {
  if (rows.length === 0)
    return (
      <p className="rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-secondary">
        {empty}
      </p>
    )
  return (
    <ol>
      {rows.map((row) => (
        <li key={row.id} className="border-t border-line">
          <Link
            to={`/security/events?event=${row.id}`}
            className="-mx-2 flex justify-between gap-3.5 rounded-md px-2 py-[11px] transition-colors hover:bg-elevated/50"
          >
            <span className="flex min-w-0 flex-col gap-0.5">
              <span className="break-words font-medium text-text-primary">{row.title}</span>
              <span className="break-words text-[13px] text-text-secondary">
                <span className="font-mono text-[12.5px]">{row.address}</span>, {row.detail}
              </span>
            </span>
            <span className="flex shrink-0 flex-col items-end gap-0.5">
              <time className="text-[13px] text-text-muted">{row.time}</time>
              {row.severity.known && <SeverityMark look={row.severity} />}
            </span>
          </Link>
        </li>
      ))}
    </ol>
  )
}
