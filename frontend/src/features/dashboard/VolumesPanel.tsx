import { Link } from 'react-router-dom'
import { Button } from '../../components/ui/Button'
import { Panel } from '../../components/ui/Panel'
import { ProgressBar } from '../../components/ui/ProgressBar'
import { Sparkline } from '../../components/ui/Sparkline'
import { formatCount } from '../../lib/format'
import type { TimeRange } from '../../lib/timeRange'
import { useVolumesPanel } from './useVolumesPanel'

export function VolumesPanel({ range, className }: { range: TimeRange; className?: string }) {
  const { volumes, context, trendFailed, retryTrend, hidden, ignoredImages } =
    useVolumesPanel(range)
  return (
    <Panel
      title="Volumes"
      className={className}
      actions={<span className="text-[13px] text-text-muted">{context}</span>}
    >
      {volumes.length === 0 && <p className="text-[13px] text-text-muted">Aucun volume mesuré.</p>}
      <ul className="flex flex-col gap-3">
        {volumes.map((volume) => (
          <li
            key={volume.mountpoint}
            className="flex flex-col gap-[7px] border-t border-line pt-3 text-[13px]"
          >
            <div className="flex items-center justify-between gap-3">
              <span className="min-w-0 truncate font-mono text-text-primary">
                {volume.mountpoint}
              </span>
              <span className="flex shrink-0 items-center gap-2.5 text-text-secondary">
                {/* Scale from empty to full: a flat line is a stable volume. */}
                <Sparkline
                  values={volume.history}
                  range={[0, 100]}
                  className="hidden h-5 w-24 sm:block"
                />
                <span className="min-w-16 whitespace-nowrap text-right">
                  {volume.change ?? '—'}
                </span>
              </span>
            </div>
            <div className="relative">
              <ProgressBar
                value={volume.percent}
                tone={volume.tone}
                label={`Occupation de ${volume.mountpoint}`}
                className="h-1.5"
              />
              {volume.mark !== null && (
                <span
                  className="absolute -inset-y-[3px] w-0.5 bg-warning"
                  style={{ left: `${volume.mark}%` }}
                  title={`Alerte à ${volume.mark} %`}
                />
              )}
            </div>
            <div className="flex justify-between gap-3 text-[12.5px] text-text-muted">
              <span>{volume.usage}</span>
              <span>
                {volume.percentText}
                {volume.mark !== null && `, alerte à ${volume.mark} %`}
              </span>
            </div>
          </li>
        ))}
      </ul>
      {trendFailed && (
        <p
          className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-warning"
          role="status"
        >
          Variation illisible.
          <Button size="sm" variant="ghost" onClick={retryTrend}>
            Réessayer
          </Button>
        </p>
      )}
      {(hidden > 0 || ignoredImages > 0) && (
        <p className="mt-auto text-[12.5px] text-text-muted">
          {hidden > 0 &&
            `${formatCount(hidden)} autre${hidden > 1 ? 's' : ''} volume${hidden > 1 ? 's' : ''}. `}
          {ignoredImages > 0 &&
            `${formatCount(ignoredImages)} image${ignoredImages > 1 ? 's' : ''} Snap non comptée${ignoredImages > 1 ? 's' : ''}. `}
          <Link to="/storage" className="text-text-secondary underline-offset-4 hover:underline">
            Voir le stockage
          </Link>
        </p>
      )}
    </Panel>
  )
}
