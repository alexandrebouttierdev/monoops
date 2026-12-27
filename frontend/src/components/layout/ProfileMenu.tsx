import { ChevronDown, LogOut, UserRound } from 'lucide-react'
import type { MouseEvent } from 'react'
import { Link } from 'react-router-dom'
import { useSession, useSignOut } from '../../hooks/useSession'

const itemClass =
  'flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-[13px] text-text-secondary transition-colors hover:bg-elevated hover:text-text-primary'

// The browser closes the menu on Escape and outside clicks, not on navigation.
function closeMenu(event: MouseEvent<HTMLElement>) {
  event.currentTarget.closest<HTMLElement>('[popover]')?.hidePopover?.()
}

/** Account menu, a native popover: no script for focus, Escape or outside clicks. */
export function ProfileMenu() {
  const { user, roleLabel } = useSession()
  const signOut = useSignOut()
  const name = user?.username ?? 'Compte'

  return (
    <>
      <button
        type="button"
        popoverTarget="profile-menu"
        className="flex h-8 items-center gap-2 rounded-md pl-1 pr-1.5 text-[13px] text-text-secondary transition-colors hover:bg-elevated hover:text-text-primary"
        aria-label={`Compte ${name}`}
      >
        <span
          className="flex h-[26px] w-[26px] items-center justify-center rounded-full bg-elevated text-xs font-semibold text-text-primary"
          aria-hidden="true"
        >
          {name.charAt(0).toUpperCase()}
        </span>
        <span className="hidden max-w-[110px] truncate md:block">{name}</span>
        <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      <div
        id="profile-menu"
        popover="auto"
        className="menu-popover w-56 rounded-xl border border-line-strong bg-card p-1.5 text-text-primary shadow-overlay"
      >
        <div className="border-b border-line px-2.5 pb-2.5 pt-1.5">
          <p className="truncate text-[13px] font-semibold">{name}</p>
          {roleLabel && <p className="text-xs text-text-muted">{roleLabel}</p>}
        </div>
        <div className="pt-1.5">
          <Link to="/settings" className={itemClass} onClick={closeMenu}>
            <UserRound className="h-4 w-4" aria-hidden="true" />
            Compte et paramètres
          </Link>
          <button
            type="button"
            className={itemClass}
            onClick={signOut.signOut}
            disabled={signOut.isPending}
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
            Se déconnecter
          </button>
          {signOut.error && (
            <p className="px-2.5 py-1.5 text-xs text-danger" role="alert">
              {signOut.error.message}
            </p>
          )}
        </div>
      </div>
    </>
  )
}
