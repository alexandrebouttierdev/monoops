import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import type { CrowdSecBlockModel } from '../../lib/securityModule'
import { BlockMessage } from './BlockMessage'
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
        <BlockMessage
          kind="unknown"
          title="Aucune lecture réussie encore"
          text="Les premiers nombres arrivent avec la première lecture."
        />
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
