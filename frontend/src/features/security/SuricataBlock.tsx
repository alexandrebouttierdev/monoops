import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import type { SuricataBlockModel } from '../../lib/suricata'
import { BlockMessage } from './BlockMessage'
import { RankedList } from './RankedList'
import { SeverityCounts } from './SeverityCounts'
import { SourceStateLabel } from './SourceStateLabel'

/** Suricata by severity, with its most frequent signatures. */
export function SuricataBlock({ block }: { block: SuricataBlockModel }) {
  return (
    <Panel
      title="Suricata"
      level="section"
      context={<SourceStateLabel state={block.state} />}
      actions={<PanelLink to="/security/suricata">Détail</PanelLink>}
    >
      {block.unknown && (
        <BlockMessage kind="unknown" title={block.unknown.title} text={block.unknown.text} />
      )}
      {block.quiet && (
        <BlockMessage
          kind="quiet"
          title={block.quiet}
          text="Suricata a été lu et n’a rien signalé sur la période."
        />
      )}
      {block.split && <SeverityCounts split={block.split} stale={block.stale} />}
      {block.signatures.length > 0 && (
        <div className="flex flex-col gap-3">
          <h4 className="text-[14.5px] font-semibold text-text-primary">Signatures fréquentes</h4>
          <RankedList
            plain
            items={block.signatures.map((row) => ({ ...row, detail: row.look.label }))}
          />
        </div>
      )}
      {block.note && <p className="text-pretty text-[13px] text-text-secondary">{block.note}</p>}
    </Panel>
  )
}
