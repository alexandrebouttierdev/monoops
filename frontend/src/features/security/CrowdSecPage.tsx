import { Button } from '../../components/ui/Button'
import { ErrorState } from '../../components/ui/ErrorState'
import { InlineLoader, LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import { EventBars } from './EventBars'
import { Figures } from './Figures'
import { LatestEvents } from './LatestEvents'
import { NoSource } from './NoSource'
import { Notice } from './Notice'
import { RankedList } from './RankedList'
import { SourceStateLabel } from './SourceStateLabel'
import { useCrowdSecPage, type CrowdSecPageModel } from './useCrowdSecPage'

/** Alerts, scenarios and decisions of CrowdSec, read only. */
export function CrowdSecPage() {
  const page = useCrowdSecPage()
  const { state, view } = page
  return (
    <div className="flex flex-col gap-5">
      {!view && <h1 className="sr-only">CrowdSec</h1>}
      {state.isLoading && <LoadingState label="Lecture de CrowdSec…" rows={3} />}
      {state.isError && (
        <ErrorState
          title={view ? 'Données non actualisées' : 'Données illisibles'}
          message={state.error.message}
          onRetry={state.refetch}
        />
      )}
      {view?.empty && <NoSource canManage={page.canManage} />}
      {view && !view.empty && (
        <>
          <PageHeader
            title={view.headline}
            badge={<SourceStateLabel state={view.tool} />}
            description="Lecture seule : MonoOps n’ajoute et ne lève aucune décision. Les listes communautaires ne sont pas comptées."
            actions={
              <SegmentedTabs
                options={page.windows}
                value={page.window}
                onChange={page.setWindow}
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
              erreur {failure.state}. Ses nombres datent de la dernière lecture réussie.
            </Notice>
          ))}
          {view.truncated && (
            <Notice kind="info">
              Plus de décisions actives que MonoOps n’en lit : la liste et les nombres sont un
              minimum.
            </Notice>
          )}
          {view.figures && (
            <section
              aria-label="CrowdSec en nombres"
              className="rounded-xl border border-line bg-card px-4 py-4 sm:px-5"
            >
              <Figures figures={view.figures.figures} stale={view.figures.stale} />
            </section>
          )}
          {view.chart && (
            <Panel
              title={view.chart.title}
              level="section"
              actions={
                <span className="text-[13px] text-text-muted">
                  CrowdSec ne donne pas de sévérité
                </span>
              }
            >
              <EventBars series={view.chart.series} ticks={view.chart.ticks} />
            </Panel>
          )}
          <DecisionsPanel page={page} showSource={view.severalSources} />
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Scénarios fréquents" level="section" context={view.alerts ?? undefined}>
              {view.scenarios.length > 0 ? (
                <RankedList items={view.scenarios} />
              ) : (
                <p className="rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-secondary">
                  {view.alerts === null
                    ? 'Les scénarios viennent des alertes, qui ne sont pas lues.'
                    : 'Aucun scénario déclenché sur la période.'}
                </p>
              )}
            </Panel>
            <Panel
              title="Dernières alertes"
              level="section"
              actions={<PanelLink to="/security/events">Toutes les alertes</PanelLink>}
            >
              {page.latest.state.isLoading && <InlineLoader />}
              {page.latest.state.isError && (
                <ErrorState
                  message={page.latest.state.error.message}
                  onRetry={page.latest.state.refetch}
                />
              )}
              {!page.latest.state.isLoading && !page.latest.state.isError && (
                <LatestEvents rows={page.latest.rows} empty="Aucune alerte enregistrée." />
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  )
}

const head = 'whitespace-nowrap pb-2.5 pr-4 text-xs font-medium text-text-muted last:pr-0'
const cell = 'border-t border-line py-[11px] pr-4 align-top last:pr-0'

function DecisionsPanel({ page, showSource }: { page: CrowdSecPageModel; showSource: boolean }) {
  const { state, rows, hasMore, loadingMore, loadMore } = page.decisions
  return (
    <Panel title="Décisions actives" level="section">
      {state.isLoading && <InlineLoader />}
      {state.isError && <ErrorState message={state.error.message} onRetry={state.refetch} />}
      {!state.isLoading && !state.isError && rows.length === 0 && (
        <p className="rounded-md bg-inset px-4 py-6 text-center text-[13px] text-text-secondary">
          Aucune décision active lue.
        </p>
      )}
      {rows.length > 0 && (
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[720px] border-collapse text-left text-[13px]">
            <thead>
              <tr>
                <th scope="col" className={head}>
                  Cible
                </th>
                <th scope="col" className={head}>
                  Décision
                </th>
                <th scope="col" className={head}>
                  Scénario
                </th>
                <th scope="col" className={head}>
                  Origine
                </th>
                {showSource && (
                  <th scope="col" className={head}>
                    Source
                  </th>
                )}
                <th scope="col" className={`${head} text-right`}>
                  Temps restant
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id}>
                  <th scope="row" className={`${cell} font-normal`}>
                    <span className="break-all font-mono text-[12.5px]">{row.value}</span>
                    {row.scope && <span className="text-text-muted"> {row.scope}</span>}
                  </th>
                  <td className={cell}>{row.type}</td>
                  <td className={`${cell} text-text-secondary`}>
                    {row.scenario ? (
                      <span className="break-words font-mono text-[12.5px] text-text-primary">
                        {row.scenario}
                      </span>
                    ) : (
                      'Ajout manuel'
                    )}
                  </td>
                  <td className={`${cell} text-text-secondary`}>{row.origin}</td>
                  {showSource && <td className={`${cell} text-text-secondary`}>{row.source}</td>}
                  <td className={`${cell} whitespace-nowrap text-right`}>{row.remaining}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {hasMore && (
        <Button size="sm" className="self-start" loading={loadingMore} onClick={loadMore}>
          Charger la suite
        </Button>
      )}
    </Panel>
  )
}
