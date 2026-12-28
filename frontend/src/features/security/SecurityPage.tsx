import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import { CrowdSecBlock } from './CrowdSecBlock'
import { BarLegend, EventBars } from './EventBars'
import { LatestEvents } from './LatestEvents'
import { NoSource } from './NoSource'
import { Notice } from './Notice'
import { SeriousEvents } from './SeriousEvents'
import { SourceStateLabel } from './SourceStateLabel'
import { SuricataBlock } from './SuricataBlock'
import { useSecurityPage } from './useSecurityPage'

/** What the security tools reported, and whether they could be read. */
export function SecurityPage() {
  const { state, canManage, window, setWindow, windows, view } = useSecurityPage()
  return (
    <div className="flex flex-col gap-5">
      {!view && <h1 className="sr-only">Sécurité</h1>}
      {state.isLoading && <LoadingState label="Lecture des événements de sécurité…" rows={3} />}
      {state.isError && (
        <ErrorState
          title={view ? 'Synthèse non actualisée' : 'Synthèse illisible'}
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {view?.empty && <NoSource canManage={canManage} />}
      {view && !view.empty && (
        <>
          <PageHeader
            title={view.headline.title}
            description={view.headline.text}
            actions={
              <SegmentedTabs
                options={windows}
                value={window}
                onChange={setWindow}
                ariaLabel="Période"
              />
            }
          />
          {view.failures.map((failure) => (
            <Notice
              key={failure.id}
              kind="warning"
              action={<PanelLink to="/security/sources">Voir la source</PanelLink>}
            >
              <strong className="font-semibold text-text-primary">{failure.name}</strong> est en
              erreur {failure.state} : {failure.problem.toLowerCase()}. Ses événements manquent
              ci-dessous.
            </Notice>
          ))}
          {view.chart && (
            <Panel
              title={view.chart.title}
              level="section"
              context={view.chart.context}
              actions={view.chart.withSeverities ? <BarLegend /> : undefined}
            >
              <EventBars series={view.chart.series} ticks={view.chart.ticks} />
              {view.chart.severalTools && (
                <p className="text-pretty text-[13px] text-text-secondary">
                  Deux outils peuvent signaler le même incident : ce total compte des événements,
                  pas des attaques distinctes.
                </p>
              )}
            </Panel>
          )}
          <div className="grid gap-4 xl:grid-cols-12">
            {view.serious ? (
              <Panel
                title="Derniers événements graves"
                level="section"
                className="xl:col-span-7"
                actions={<PanelLink to={view.serious.to}>{view.serious.link}</PanelLink>}
              >
                <SeriousEvents rows={view.serious.rows} />
              </Panel>
            ) : (
              <Panel
                title="Derniers événements"
                level="section"
                className="xl:col-span-7"
                actions={<PanelLink to="/security/events">Tous les événements</PanelLink>}
              >
                <LatestEvents rows={view.latest} empty="Aucun événement enregistré." />
              </Panel>
            )}
            <div className="flex flex-col gap-4 xl:col-span-5">
              <Panel
                title="Sources"
                level="section"
                actions={
                  <PanelLink to="/security/sources">{canManage ? 'Gérer' : 'Détail'}</PanelLink>
                }
              >
                <ul>
                  {view.sources.map((source) => (
                    <li
                      key={source.id}
                      className="flex items-center justify-between gap-3.5 border-t border-line py-3"
                    >
                      <span className="flex min-w-0 flex-col">
                        <strong className="break-words font-semibold text-text-primary">
                          {source.name}
                        </strong>
                        <span className="text-[13px] text-text-secondary">{source.kind}</span>
                      </span>
                      <span className="flex shrink-0 flex-col items-end gap-px">
                        <SourceStateLabel state={source.state} />
                        <span className="text-[12.5px] text-text-muted">{source.state.detail}</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </Panel>
              {view.crowdSec && !view.suricata && <CrowdSecBlock block={view.crowdSec} />}
              {view.suricata && !view.crowdSec && <SuricataBlock block={view.suricata} />}
            </div>
          </div>
          {view.crowdSec && view.suricata && (
            <div className="grid gap-4 xl:grid-cols-2">
              <CrowdSecBlock block={view.crowdSec} />
              <SuricataBlock block={view.suricata} />
            </div>
          )}
        </>
      )}
    </div>
  )
}
