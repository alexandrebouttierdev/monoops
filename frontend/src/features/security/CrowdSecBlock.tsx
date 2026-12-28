import { Hourglass } from 'lucide-react'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import type { CrowdSecBlockModel } from '../../lib/securityModule'
import { Figures } from './Figures'
import { RankedList } from './RankedList'
import { SourceStateLabel } from './SourceStateLabel'

/** CrowdSec in three numbers and its most frequent scenarios. */
export function CrowdSecBlock({ block }: { block: CrowdSecBlockModel }) {
  return (
    <Panel
      title="CrowdSec"
      level="section"
      context={<SourceStateLabel state={block.state} />}
      actions={<PanelLink to="/security/crowdsec">Détail</PanelLink>}
    >
      {block.pending ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-1 rounded-md bg-inset px-4 py-7 text-center">
          <Hourglass className="mb-1 h-5 w-5 text-text-muted" aria-hidden="true" />
          <strong className="font-semibold text-text-primary">Aucune lecture réussie encore</strong>
          <span className="text-[13px] text-text-secondary">
            Les premiers nombres arrivent avec la première lecture.
          </span>
        </div>
      ) : (
        <>
          <Figures figures={block.figures} stale={block.stale} />
          {block.scenarios.length > 0 && (
            <div className="flex flex-col gap-3">
              <h4 className="text-[14.5px] font-semibold text-text-primary">Scénarios fréquents</h4>
              <RankedList items={block.scenarios} />
            </div>
          )}
          {block.note && <p className="text-[13px] text-text-secondary">{block.note}</p>}
        </>
      )}
    </Panel>
  )
}
