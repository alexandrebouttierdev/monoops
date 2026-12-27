import { useQueryClient } from '@tanstack/react-query'
import { useAlertRulesQuery, useCurrentMetricsQuery, useDashboardQuery } from './queries'

/** Page state: each zone reads its own data and fails on its own. */
export function useDashboard() {
  const queryClient = useQueryClient()
  const dashboard = useDashboardQuery()
  const current = useCurrentMetricsQuery()
  // The rules give the gauges their thresholds: without this wait, a level
  // would flash with the default ones. Failing, they do not hold the page.
  const rules = useAlertRulesQuery()
  const measured = dashboard.data !== undefined && current.data !== undefined

  return {
    ready: measured && !rules.isLoading,
    /** Only when nothing can be shown; a failed refresh keeps the last values. */
    error: measured ? null : (dashboard.error ?? current.error),
    retry: () => void queryClient.invalidateQueries(),
  }
}
