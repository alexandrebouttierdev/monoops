import type { UseQueryResult } from '@tanstack/react-query'
import { describe, expect, it, vi } from 'vitest'
import { ApiError } from '../lib/api/client'
import { loadState } from './loadState'

function query(partial: Partial<UseQueryResult<unknown>>) {
  return {
    isLoading: false,
    isError: false,
    error: null,
    refetch: vi.fn(),
    ...partial,
  } as UseQueryResult<unknown>
}

describe('loadState', () => {
  it('exposes the error only when the query failed', () => {
    const failed = loadState(query({ isError: true, error: new Error('boom') }))
    expect(failed.isError && failed.error.message).toBe('boom')
    const ok = loadState(query({ isLoading: true }))
    expect(ok).toMatchObject({ isLoading: true, isError: false, error: null })
  })

  it('tells an absent module from a failure', () => {
    const absent = new ApiError(503, 'Pas avec Docker.', 'NOT_IN_CONTAINER')
    expect(loadState(query({ isError: true, error: absent })).absent).toBe('Pas avec Docker.')
    const broken = new ApiError(503, 'Base indisponible.', 'VULNERABILITIES_UNAVAILABLE')
    expect(loadState(query({ isError: true, error: broken })).absent).toBeNull()
    expect(loadState(query({})).absent).toBeNull()
  })

  it('retries through refetch', () => {
    const refetch = vi.fn()
    loadState(query({ refetch })).refetch()
    expect(refetch).toHaveBeenCalledOnce()
  })
})
