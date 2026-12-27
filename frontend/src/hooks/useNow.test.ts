import { act, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useNow } from './useNow'

describe('useNow', () => {
  afterEach(() => vi.useRealTimers())

  it('follows the clock and stops with its component', () => {
    vi.useFakeTimers({ now: 1_000 })
    const { result, unmount } = renderHook(() => useNow(500))
    expect(result.current).toBe(1_000)
    act(() => vi.advanceTimersByTime(1_500))
    expect(result.current).toBe(2_500)
    unmount()
    expect(vi.getTimerCount()).toBe(0)
  })
})
