import { useQuery } from '@tanstack/react-query'
import { getUpdateStatus } from '../lib/api/updates'
import { useRefreshInterval } from '../lib/refresh'

export const updateQueryKey = ['update'] as const

/** Steps of a running update are followed whatever the refresh setting. */
const runningInterval = 2_000
const idleInterval = 5 * 60_000

/** Installed version, latest release and last update. */
export function useUpdateStatus() {
  const refreshInterval = useRefreshInterval()
  return useQuery({
    queryKey: updateQueryKey,
    queryFn: getUpdateStatus,
    refetchInterval: (query) => {
      // The last answer stays while the Manager restarts, and so does the polling.
      if (query.state.data?.run?.state === 'running') return runningInterval
      return refreshInterval ? idleInterval : false
    },
  })
}
