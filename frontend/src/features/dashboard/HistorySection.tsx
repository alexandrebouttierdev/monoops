import { MonitoringChart } from '../../components/charts/MonitoringChart'
import { SegmentedTabs } from '../../components/ui/SegmentedTabs'
import { Select } from '../../components/ui/Select'
import { useHistorySection } from './useHistorySection'
import { VolumesPanel } from './VolumesPanel'

/** Charts sharing one crosshair: the same instant is read on all of them. */
const group = 'overview'

/** How the machine got there: every chart over the same range. */
export function HistorySection() {
  const { range, setRange, ranges, context, cpu, memory, network } = useHistorySection()
  return (
    <section aria-label="Historique" className="space-y-4 pt-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h2 className="text-lg font-semibold tracking-[-0.02em] text-text-primary">Historique</h2>
          <span className="text-[13px] text-text-muted">{context}</span>
        </div>
        <SegmentedTabs
          options={ranges}
          value={range}
          onChange={setRange}
          ariaLabel="Période des graphiques"
        />
      </div>
      <div className="grid gap-4 xl:grid-cols-12">
        <MonitoringChart title="Processeur" {...cpu} group={group} className="xl:col-span-7" />
        <MonitoringChart title="Mémoire" {...memory} group={group} className="xl:col-span-5" />
        <MonitoringChart
          title="Réseau"
          {...network.chart}
          group={group}
          className="xl:col-span-7"
          context={
            network.interfaces.length > 1 ? (
              <Select
                aria-label="Interface réseau du graphique"
                value={network.name}
                onChange={(event) => network.setSelected(event.target.value)}
                compact
                className="max-w-32 truncate font-mono"
              >
                {network.interfaces.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </Select>
            ) : (
              <span className="truncate font-mono text-[12.5px] text-text-muted">
                {network.name}
              </span>
            )
          }
        />
        <VolumesPanel range={range} className="xl:col-span-5" />
      </div>
    </section>
  )
}
