import { useQuery } from '@tanstack/react-query'
import { listSecuritySources } from '../lib/api/securityModule'
import { useRefreshInterval } from '../lib/refresh'
import { loadState } from './loadState'

/** Root key of the security module: invalidated after any change of a source. */
export const securityModuleQueryKey = ['security-module'] as const

/** The security sources, shared by the navigation, the pages and the rules. */
export function useSecuritySources() {
  const refreshInterval = useRefreshInterval()
  const query = useQuery({
    queryKey: [...securityModuleQueryKey, 'sources'],
    queryFn: listSecuritySources,
    refetchInterval: refreshInterval || false,
  })
  const sources = query.data?.sources ?? []
  return {
    state: loadState(query),
    data: query.data,
    sources,
    hasCrowdSec: sources.some((source) => source.type === 'crowdsec'),
  }
}
