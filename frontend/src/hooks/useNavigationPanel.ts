import { useEffect, useRef, useState } from 'react'

/**
 * Navigation opened as a panel over the page, below the desktop width. The
 * focus enters it when it opens and goes back when it closes; Escape closes it,
 * and so does moving the focus out of it.
 */
export function useNavigationPanel() {
  const [open, setOpen] = useState(false)
  const panelRef = useRef<HTMLElement>(null)

  useEffect(() => {
    const panel = panelRef.current
    if (!open || !panel) return
    const opener = document.activeElement
    panel.querySelector<HTMLElement>('button, a')?.focus()

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false)
    }
    const onFocusIn = (event: FocusEvent) => {
      if (event.target instanceof Node && !panel.contains(event.target)) setOpen(false)
    }
    document.addEventListener('keydown', onKeyDown)
    document.addEventListener('focusin', onFocusIn)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      document.removeEventListener('focusin', onFocusIn)
      if (panel.contains(document.activeElement) && opener instanceof HTMLElement) opener.focus()
    }
  }, [open])

  return { open, panelRef, show: () => setOpen(true), close: () => setOpen(false) }
}
