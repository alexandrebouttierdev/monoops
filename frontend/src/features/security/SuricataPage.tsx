import { Link } from 'react-router-dom'
import { ErrorState } from '../../components/ui/ErrorState'
import { LoadingState } from '../../components/ui/LoadingState'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { PanelLink } from '../../components/ui/PanelLink'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import { BarLegend, EventBars } from './EventBars'
import { LatestEvents } from './LatestEvents'
import { NoSource } from './NoSource'
import { Notice } from './Notice'
import { RankedList } from './RankedList'
import { SeverityCounts } from './SeverityCounts'
import { SeverityMark } from './SeverityMark'
import { SourceStateLabel } from './SourceStateLabel'
import { useSuricataPage, type SuricataView } from './useSuricataPage'

/** Alerts of Suricata: severities, signatures, addresses and how it is read. */
export function SuricataPage() {
  const page = useSuricataPage()
  const { state, view } = page
  return (
    <div className="flex flex-col gap-5">
      {!view && <h1 className="sr-only">Suricata</h1>}
      {state.isLoading && <LoadingState label="Lecture de Suricata…" rows={3} />}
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
            title={view.headline.title}
            badge={<SourceStateLabel state={view.tool} />}
            description={view.headline.text}
            actions={
              <SegmentedTabs
                options={page.windows}
                value={page.window}
                onChange={page.setWindow}
                ariaLabel="Période"
              />
            }
          />
          <Warnings view={view} />
          {view.split && (
            <section
              aria-label="Alertes par sévérité"
              className="rounded-xl border border-line bg-card px-4 py-4 sm:px-5"
            >
              <SeverityCounts split={view.split} />
            </section>
          )}
          {view.chart && (
            <Panel title={view.chart.title} level="section" actions={<BarLegend />}>
              <EventBars series={view.chart.series} ticks={view.chart.ticks} />
            </Panel>
          )}
          {view.signatures.length > 0 && <Signatures view={view} />}
          {view.signatures.length > 0 && <Rankings view={view} />}
          {view.latest.length > 0 && (
            <Panel
              title="Dernières détections"
              level="section"
              actions={<PanelLink to={view.latestTo}>Toutes</PanelLink>}
            >
              <LatestEvents rows={view.latest} empty="" />
            </Panel>
          )}
          <Intake view={view} />
        </>
      )}
    </div>
  )
}

function Warnings({ view }: { view: SuricataView }) {
  return (
    <>
      {view.failures.map((failure) => (
        <Notice
          key={failure.id}
          kind="warning"
          action={<PanelLink to="/security/sources">Voir la source</PanelLink>}
        >
          <strong className="font-semibold text-text-primary">{failure.name}</strong> est en erreur{' '}
          {failure.state} : {failure.problem}. Ses alertes manquent depuis.
        </Notice>
      ))}
      {view.silence && <Notice kind="info">{view.silence}</Notice>}
      {view.blindSensors.map((sensor) => (
        <Notice key={sensor.id} kind="warning">
          Le Suricata de la source{' '}
          <strong className="font-semibold text-text-primary">{sensor.name}</strong> a perdu{' '}
          {sensor.share} des paquets depuis son démarrage : il n’a pas tout vu.
        </Notice>
      ))}
    </>
  )
}

const head = 'whitespace-nowrap pb-2.5 pr-4 text-xs font-medium text-text-muted last:pr-0'
// A phone keeps the signature, its severity and its count.
const wide = 'hidden md:table-cell'
const cell = 'border-t border-line py-[11px] pr-4 align-top last:pr-0'

function Signatures({ view }: { view: SuricataView }) {
  return (
    <Panel
      title="Signatures fréquentes"
      level="section"
      actions={<Aside text={view.signaturesShown} />}
    >
      <div className="relative overflow-x-auto">
        <table className="w-full border-collapse text-left text-[13px]">
          <thead>
            <tr>
              <th scope="col" className={head}>
                Signature
              </th>
              <th scope="col" className={`${head} ${wide}`}>
                Catégorie
              </th>
              <th scope="col" className={head}>
                Sévérité
              </th>
              <th scope="col" className={`${head} ${wide}`}>
                Dernière
              </th>
              <th scope="col" className={`${head} text-right`}>
                Alertes
              </th>
            </tr>
          </thead>
          <tbody>
            {view.signatures.map((row) => (
              <tr key={row.name}>
                <th scope="row" className={`${cell} font-medium`}>
                  <Link
                    to={row.to}
                    className="text-text-primary [overflow-wrap:anywhere] hover:underline"
                  >
                    {row.name}
                  </Link>
                </th>
                <td className={`${cell} ${wide} text-text-secondary`}>{row.category}</td>
                <td className={cell}>
                  <SeverityMark look={row.look} />
                </td>
                <td className={`${cell} ${wide} whitespace-nowrap text-text-secondary`}>
                  {row.last}
                </td>
                <td className={`${cell} text-right font-semibold`}>{row.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

function Aside({ text }: { text: string | null }) {
  return text && <span className="text-[13px] text-text-muted">{text}</span>
}

function Rankings({ view }: { view: SuricataView }) {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <Panel title="Catégories" level="section" actions={<Aside text={view.categoriesShown} />}>
        <RankedList items={view.categories} plain />
      </Panel>
      <Panel
        title="Adresses fréquentes"
        level="section"
        actions={<Aside text={view.addressesShown ?? 'à l’origine du trafic'} />}
      >
        <RankedList items={view.addresses} />
      </Panel>
      <Panel title="Protocoles" level="section" actions={<Aside text={view.protocolsShown} />}>
        <RankedList items={view.protocols} plain />
      </Panel>
    </div>
  )
}

/** What came in, so that a number of alerts can be trusted. */
function Intake({ view }: { view: SuricataView }) {
  return (
    <Panel title="Lecture" level="section" context={view.during}>
      <ul>
        {view.intake.map((source) => (
          <li
            key={source.id}
            className="grid gap-x-6 gap-y-1 border-t border-line py-3 text-[13px] sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]"
          >
            <span className="flex min-w-0 flex-col">
              <strong className="break-words font-semibold text-text-primary">{source.name}</strong>
              <span className="text-text-secondary">{source.kind}</span>
            </span>
            <span className="flex min-w-0 flex-col gap-0.5 text-pretty text-text-secondary">
              <span>{source.counts}</span>
              {source.refused && <span>{source.refused}</span>}
              {source.sensor && <span>{source.sensor}</span>}
            </span>
          </li>
        ))}
      </ul>
      {view.records.length > 0 && (
        <p className="flex flex-wrap gap-x-4 gap-y-1 border-t border-line pt-3 text-[13px] text-text-secondary">
          Relevés du trafic gardés, qui ne sont pas des alertes :
          {view.records.map((record) => (
            <Link key={record.kind} to={record.to} className="hover:underline">
              {record.label}{' '}
              <strong className="font-semibold text-text-primary">{record.value}</strong>
            </Link>
          ))}
        </p>
      )}
    </Panel>
  )
}
