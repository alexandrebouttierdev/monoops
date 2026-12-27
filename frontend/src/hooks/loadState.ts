import type { UseQueryResult } from '@tanstack/react-query'
import { isModuleAbsent } from '../lib/api/client'

/** Loading state of a query, without its data or TanStack internals. */
export type LoadState = {
  isLoading: boolean
  refetch: () => void
  /** Why this installation does not have the module; it is an error too. */
  absent: string | null
} & ({ isError: true; error: Error } | { isError: false; error: null })

export function loadState(query: UseQueryResult<unknown>): LoadState {
  const common = { isLoading: query.isLoading, refetch: () => void query.refetch() }
  return query.isError
    ? {
        ...common,
        isError: true,
        error: query.error,
        absent: isModuleAbsent(query.error) ? query.error.message : null,
      }
    : { ...common, isError: false, error: null, absent: null }
}
