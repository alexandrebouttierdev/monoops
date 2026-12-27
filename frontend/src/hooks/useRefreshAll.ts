import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

/** Reads again everything on screen, whatever the automatic refresh. */
export function useRefreshAll() {
  const queryClient = useQueryClient()
  const [refreshing, setRefreshing] = useState(false)
  const refresh = async () => {
    setRefreshing(true)
    // Settles once every visible query answered; a failure shows where it is.
    await queryClient.invalidateQueries()
    setRefreshing(false)
  }
  return { refresh: () => void refresh(), refreshing }
}
