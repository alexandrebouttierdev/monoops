import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { securityModuleQueryKey } from '../../hooks/useSecuritySources'
import { getSecurityOverview, type SecurityWindowName } from '../../lib/api/securityModule'
import { useRefreshInterval } from '../../lib/refresh'

/** The overview of a period; the last one stays while another is read. */
export function useSecurityOverview(window: SecurityWindowName, enabled = true) {
  const refreshInterval = useRefreshInterval()
  return useQuery({
    queryKey: [...securityModuleQueryKey, 'overview', window],
    queryFn: () => getSecurityOverview(window),
    placeholderData: keepPreviousData,
    refetchInterval: refreshInterval || false,
    enabled,
  })
}
