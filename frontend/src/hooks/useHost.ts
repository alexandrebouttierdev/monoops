import { useQuery } from '@tanstack/react-query'
import { isUnreachable } from '../lib/api/client'
import { getHost } from '../lib/api/monitoring'
import { useRefreshInterval } from '../lib/refresh'

/** Host identity and system collector state, shared by the layout. */
export function useHost() {
  const refreshInterval = useRefreshInterval()
  const host = useQuery({
    queryKey: ['host'],
    queryFn: getHost,
    staleTime: 30_000,
    retry: false,
    refetchInterval: refreshInterval || false,
  })
  const data = host.data ?? null
  const unreachable = isUnreachable(host.error) || host.fetchStatus === 'paused'
  return {
    host: data,
    /** The Manager does not answer, or the browser is offline. */
    unreachable,
    /** The last request failed, whatever the reason: the values are old. */
    failed: host.isError,
    /** The collection runs, as far as the last answer can still tell. */
    online: data?.collector.status === 'ok' && !unreachable && !host.isError,
    /** "Distribution version", or Linux when unknown. */
    osLabel: data ? `${data.os.distribution || 'Linux'} ${data.os.version || ''}`.trim() : null,
  }
}
