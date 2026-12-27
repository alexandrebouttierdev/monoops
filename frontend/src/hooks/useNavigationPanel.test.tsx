import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it } from 'vitest'
import { useNavigationPanel } from './useNavigationPanel'

function Page() {
  const { open, panelRef, show, close } = useNavigationPanel()
  return (
    <>
      <nav ref={panelRef} aria-label={open ? 'Panel, open' : 'Panel, closed'}>
        <button onClick={close}>Close</button>
      </nav>
      <button onClick={show}>Open</button>
      <button>Elsewhere</button>
    </>
  )
}

describe('useNavigationPanel', () => {
  const button = (name: string) => screen.getByRole('button', { name })

  beforeEach(async () => {
    render(<Page />)
    await userEvent.click(button('Open'))
  })

  it('moves the focus into the panel, and back when Escape closes it', async () => {
    expect(button('Close')).toHaveFocus()
    await userEvent.keyboard('{Escape}')
    expect(screen.getByLabelText('Panel, closed')).toBeInTheDocument()
    expect(button('Open')).toHaveFocus()
  })

  it('gives the focus back when a control of the panel closes it', async () => {
    await userEvent.click(button('Close'))
    expect(button('Open')).toHaveFocus()
  })

  it('closes when the focus leaves it, without calling it back', async () => {
    await userEvent.click(button('Elsewhere'))
    expect(screen.getByLabelText('Panel, closed')).toBeInTheDocument()
    expect(button('Elsewhere')).toHaveFocus()
  })
})
