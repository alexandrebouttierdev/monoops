import { ErrorState } from '../../components/ui/ErrorState'
import { ActivityPanel } from './ActivityPanel'
import { ContainersPanel } from './ContainersPanel'
import { DashboardSkeleton } from './DashboardSkeleton'
import { HealthHeader } from './HealthHeader'
import { HistorySection } from './HistorySection'
import { InterfacesSummary } from './InterfacesSummary'
import { ResourceGauges } from './ResourceGauges'
import { SecuritySection } from './SecuritySection'
import { ServicesPanel } from './ServicesPanel'
import { useDashboard } from './useDashboard'
import { VulnerabilitiesSummary } from './VulnerabilitiesSummary'

/**
 * Overview, from the question asked first to the one asked last: is all well,
 * what is it doing now, how did it get there, what runs on it, what happened.
 */
export function DashboardPage() {
  const { ready, error, retry } = useDashboard()

  if (error)
    return (
      <div className="space-y-5">
        <h1 className="text-[28px] font-semibold tracking-[-0.028em] text-text-primary">
          Vue d'ensemble
        </h1>
        <ErrorState title="Supervision illisible" message={error.message} onRetry={retry} />
      </div>
    )
  if (!ready) return <DashboardSkeleton />

  return (
    <div className="flex flex-col gap-5">
      <HealthHeader />
      <ResourceGauges />
      <HistorySection />
      <ContainersPanel />
      <SecuritySection />
      <div className="grid gap-4 xl:grid-cols-12">
        <ActivityPanel className="xl:col-span-7" />
        <ServicesPanel className="xl:col-span-5" />
      </div>
      <div className="grid gap-x-9 lg:grid-cols-2">
        <VulnerabilitiesSummary />
        <InterfacesSummary />
      </div>
      <p className="text-[12.5px] text-text-muted">
        Données collectées sur cette machine et conservées dans SQLite.
      </p>
    </div>
  )
}
