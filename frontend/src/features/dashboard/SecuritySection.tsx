import { ErrorState } from '../../components/ui/ErrorState'
import { InlineLoader } from '../../components/ui/LoadingState'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import { BlockMessage } from '../security/BlockMessage'
import { CrowdSecBlock } from '../security/CrowdSecBlock'
import { BarLegend, EventBars } from '../security/EventBars'
import { LatestEvents } from '../security/LatestEvents'
import { SeriousEvents } from '../security/SeriousEvents'
import { SourceStateLabel } from '../security/SourceStateLabel'
import { SuricataBlock } from '../security/SuricataBlock'
import { useSecuritySection, type SecuritySectionModel } from './useSecuritySection'

/** What the security tools report; absent while none is connected. */
export function SecuritySection() {
  const section = useSecuritySection()
  if (!section) return null
  const { crowdSec, suricata, combined } = section
  return (
    <section aria-label="Sécurité" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
        <div className="flex items-baseline gap-3.5">
          <h2 className="text-lg font-semibold tracking-[-0.02em] text-text-primary">Sécurité</h2>
          {section.failing && <SourceStateLabel state={section.failing} />}
        </div>
        <PanelLink to="/security">Ouvrir la synthèse</PanelLink>
      </div>
      {section.error && (
        <ErrorState title="Sécurité illisible" message={section.error} onRetry={section.retry} />
      )}
      {section.isLoading && <InlineLoader />}
      {combined && <Combined view={combined} />}
      {(crowdSec || suricata) && (
        <div className="grid gap-4 lg:grid-cols-2">
          {crowdSec && <CrowdSecBlock block={crowdSec} />}
          {suricata && <SuricataBlock block={suricata} />}
          {!combined && (
            <Panel
              title="Dernières détections"
              level="section"
              actions={<PanelLink to="/security/events">Toutes</PanelLink>}
            >
              <LatestEvents rows={section.latest} empty="Aucune détection enregistrée." />
            </Panel>
          )}
        </div>
      )}
    </section>
  )
}

/** Both tools: their events over time, and the most serious ones. */
function Combined({ view }: { view: NonNullable<SecuritySectionModel['combined']> }) {
  return (
    <div className="grid gap-4 lg:grid-cols-12">
      <Panel
        title={view.known ? view.title : 'Événements'}
        context={view.context}
        className="lg:col-span-7"
      >
        {view.known ? (
          <>
            {view.withSeverities && <BarLegend />}
            <EventBars series={view.series} ticks={view.ticks} compact />
            <p className="text-[13px] text-text-muted">
              Deux outils peuvent signaler le même incident.
            </p>
          </>
        ) : (
          <BlockMessage
            kind="unknown"
            title="Aucun événement lu encore"
            text="Le nombre d’événements arrive avec la première lecture."
          />
        )}
      </Panel>
      <Panel
        title="Derniers événements graves"
        className="lg:col-span-5"
        actions={<PanelLink to={view.seriousTo}>{view.seriousLink}</PanelLink>}
      >
        {view.serious.length > 0 ? (
          <SeriousEvents rows={view.serious} />
        ) : (
          <p className="text-pretty rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-secondary">
            Aucun événement critique ou élevé sur 24 h. CrowdSec ne donne pas de sévérité à ses
            alertes.
          </p>
        )}
      </Panel>
    </div>
  )
}
