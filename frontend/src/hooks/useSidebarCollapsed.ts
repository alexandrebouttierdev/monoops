import { useState } from 'react'

const storageKey = 'monoops-sidebar'

/** Whether the desktop navigation is reduced to its icons, kept in the browser. */
export function useSidebarCollapsed() {
  const [collapsed, setCollapsed] = useState(
    () => window.localStorage.getItem(storageKey) === 'collapsed',
  )
  const toggle = () => {
    const next = !collapsed
    window.localStorage.setItem(storageKey, next ? 'collapsed' : 'open')
    setCollapsed(next)
  }
  return { collapsed, toggle }
}
