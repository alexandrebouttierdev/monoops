import { act, renderHook } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { useSidebarCollapsed } from './useSidebarCollapsed'

describe('useSidebarCollapsed', () => {
  it('starts open and keeps the choice for the next visit', () => {
    const first = renderHook(() => useSidebarCollapsed())
    expect(first.result.current.collapsed).toBe(false)
    act(() => first.result.current.toggle())
    expect(first.result.current.collapsed).toBe(true)
    first.unmount()

    const next = renderHook(() => useSidebarCollapsed())
    expect(next.result.current.collapsed).toBe(true)
  })
})
