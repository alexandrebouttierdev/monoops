import { Link } from 'react-router-dom'
import { LoadingState } from '../../components/ui/LoadingState'
import { Panel } from '../../components/ui/Panel'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import type { BadgeTone } from '../../components/ui/Badge'
import { cn } from '../../lib/cn'
import { PanelLink } from '../../components/ui/PanelLink'
import { activityFilters, useActivityPanel } from './useActivityPanel'

const toneText: Record<BadgeTone, string> = {
  neutral: 'text-text-muted',
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-danger',
  accent: 'text-text-primary',
  info: 'text-info',
}

/** What happened, and what is still open. A filled mark is an open alert. */
export function ActivityPanel({ className }: { className?: string }) {
  const { filter, setFilter, entries, isLoading, errors, empty, more } = useActivityPanel()
  return (
    <Panel
      title="Activité"
      level="section"
      context="24 dernières heures"
      className={className}
      actions={
        <SegmentedTabs
          options={activityFilters}
          value={filter}
          onChange={setFilter}
          ariaLabel="Filtrer l’activité"
        />
      }
    >
      {errors.map((error) => (
        <p
          key={error.key}
          className="rounded-md bg-danger/12 px-3 py-2 text-[13px] text-danger-ink"
          role="alert"
        >
          {error.message}
        </p>
      ))}
      {isLoading && entries.length === 0 && (
        <LoadingState label="Lecture de l’activité…" rows={2} />
      )}
      {!isLoading && errors.length === 0 && entries.length === 0 && (
        <p className="rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-muted">
          {empty}
        </p>
      )}
      {entries.length > 0 && (
        <ol className="border-b border-line">
          {entries.map((entry) => (
            <li key={entry.key} className="border-t border-line">
              <Link
                to={entry.to}
                className="-mx-2 flex gap-3.5 rounded-md px-2 py-[11px] transition-colors hover:bg-elevated/50"
              >
                <span
                  className={cn(
                    'mt-[5px] h-[9px] w-[9px] shrink-0 rounded-full border-2 border-current',
                    entry.open && 'bg-current',
                    toneText[entry.tone],
                  )}
                  aria-hidden="true"
                />
                <span className="min-w-0 flex-1 space-y-0.5">
                  <span className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                    <strong className="text-sm font-semibold text-text-primary">
                      {entry.title}
                    </strong>
                    <span className={cn('text-[12.5px] font-medium', toneText[entry.tone])}>
                      {entry.severity}
                    </span>
                  </span>
                  <span className="block break-words text-[13px] text-text-secondary">
                    {entry.detail}
                  </span>
                </span>
                <time
                  dateTime={entry.at}
                  title={entry.date}
                  className="whitespace-nowrap text-[13px] text-text-muted"
                >
                  {entry.age}
                </time>
              </Link>
            </li>
          ))}
        </ol>
      )}
      <PanelLink to={more.to} className="mt-auto self-start">
        {more.label}
      </PanelLink>
    </Panel>
  )
}
