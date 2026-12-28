import { ErrorState } from '../../components/ui/ErrorState'
import { InlineLoader } from '../../components/ui/LoadingState'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import { CrowdSecBlock } from '../security/CrowdSecBlock'
import { LatestEvents } from '../security/LatestEvents'
import { useSecuritySection } from './useSecuritySection'

/** What the security tools report; absent while none is connected. */
export function SecuritySection() {
  const section = useSecuritySection()
  if (!section) return null
  return (
    <section aria-label="Sécurité" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
        <h2 className="text-lg font-semibold tracking-[-0.02em] text-text-primary">Sécurité</h2>
        <PanelLink to="/security">Ouvrir la synthèse</PanelLink>
      </div>
      {section.error && (
        <ErrorState title="Sécurité illisible" message={section.error} onRetry={section.retry} />
      )}
      {section.isLoading && <InlineLoader />}
      {section.crowdSec && (
        <div className="grid gap-4 lg:grid-cols-2">
          <CrowdSecBlock block={section.crowdSec} />
          <Panel
            title="Dernières détections"
            level="section"
            actions={<PanelLink to="/security/events">Toutes</PanelLink>}
          >
            <LatestEvents rows={section.latest} empty="Aucune détection enregistrée." />
          </Panel>
        </div>
      )}
    </section>
  )
}
