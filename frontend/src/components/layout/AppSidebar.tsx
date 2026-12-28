import { PanelLeftClose, PanelLeftOpen, X } from 'lucide-react'
import type { Ref } from 'react'
import { NavLink } from 'react-router-dom'
import { useHost } from '../../hooks/useHost'
import { useOpenAlerts } from '../../hooks/useOpenAlerts'
import { useSecuritySources } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import { cn } from '../../lib/cn'
import { APP_VERSION } from '../../lib/version'
import { Logo } from '../ui/Logo'
import { StatusDot } from '../ui/StatusDot'
import { navigationGroups, type NavItem } from './navigation'
import { UpdateNotice } from './UpdateNotice'

const iconButton =
  'rounded-md p-1.5 text-text-muted transition-colors hover:bg-elevated hover:text-text-primary'

type AppSidebarProps = {
  /** Open as a panel, below the desktop width. */
  open: boolean
  panelRef: Ref<HTMLElement>
  /** Reduced to its icons, on desktop only. */
  collapsed: boolean
  onClose: () => void
  onToggleCollapsed: () => void
}

function SidebarLink({
  item,
  collapsed,
  alerts,
  onNavigate,
}: {
  item: NavItem
  collapsed: boolean
  alerts: { count: number; critical: boolean } | null
  onNavigate: () => void
}) {
  return (
    <NavLink
      to={item.to}
      end={item.exact}
      onClick={onNavigate}
      title={collapsed ? item.label : undefined}
      className={({ isActive }) =>
        cn(
          'relative flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13.5px] transition-colors duration-[120ms]',
          collapsed && 'lg:justify-center lg:px-0',
          isActive
            ? 'bg-elevated font-medium text-text-primary'
            : 'text-text-secondary hover:bg-elevated/60 hover:text-text-primary',
        )
      }
    >
      <item.icon className="h-4 w-4 shrink-0" aria-hidden="true" />
      <span className={cn('flex-1 truncate', collapsed && 'lg:sr-only')}>{item.label}</span>
      {alerts && (
        <span
          className={cn(
            'min-w-[18px] rounded-full px-1.5 text-center text-xs font-semibold leading-[18px]',
            alerts.critical ? 'bg-danger/16 text-danger-ink' : 'bg-warning/16 text-warning-ink',
            collapsed && 'lg:absolute lg:-right-0.5 lg:-top-1 lg:bg-surface',
          )}
        >
          <span className="sr-only">, ouvertes : </span>
          {alerts.count > 99 ? '99+' : alerts.count}
        </span>
      )}
    </NavLink>
  )
}

export function AppSidebar({
  open,
  panelRef,
  collapsed,
  onClose,
  onToggleCollapsed,
}: AppSidebarProps) {
  const { host, online, osLabel } = useHost()
  const { canManageUsers } = useSession()
  const { activeCount, hasCritical } = useOpenAlerts()
  const { hasCrowdSec } = useSecuritySources()
  const alerts = activeCount > 0 ? { count: activeCount, critical: hasCritical } : null

  return (
    <>
      <div
        className={cn(
          'fixed inset-0 z-40 bg-black/60 transition-opacity lg:hidden',
          open ? 'opacity-100' : 'pointer-events-none opacity-0',
        )}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        ref={panelRef}
        className={cn(
          'fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-line bg-surface duration-200 lg:visible lg:translate-x-0',
          // Opening makes it visible at once, so that it can take the focus.
          open
            ? 'visible translate-x-0 transition-[transform,width]'
            : 'invisible -translate-x-full transition-[transform,width,visibility]',
          collapsed && 'lg:w-16',
        )}
        aria-label="Navigation principale"
      >
        <div
          className={cn(
            'flex h-[60px] shrink-0 items-center justify-between px-4',
            collapsed && 'lg:justify-center lg:px-0',
          )}
        >
          <Logo compact={false} className={cn(collapsed && 'lg:[&>span]:hidden')} />
          <button
            type="button"
            onClick={onClose}
            className={cn(iconButton, 'lg:hidden')}
            aria-label="Fermer le menu"
          >
            <X className="h-4 w-4" />
          </button>
          {!collapsed && (
            <button
              type="button"
              onClick={onToggleCollapsed}
              className={cn(iconButton, 'hidden lg:block')}
              aria-label="Réduire la navigation"
              title="Réduire la navigation"
            >
              <PanelLeftClose className="h-4 w-4" />
            </button>
          )}
        </div>

        <nav className="flex-1 space-y-[18px] overflow-y-auto px-3 pb-4 pt-1.5">
          {collapsed && (
            <button
              type="button"
              onClick={onToggleCollapsed}
              className={cn(iconButton, 'mx-auto hidden lg:block')}
              aria-label="Développer la navigation"
              title="Développer la navigation"
            >
              <PanelLeftOpen className="h-4 w-4" />
            </button>
          )}
          {navigationGroups({ canManageUsers, hasCrowdSec }).map((group) => (
            <div key={group.title}>
              <p className={cn('mb-1.5 px-2.5 text-xs text-text-muted', collapsed && 'lg:sr-only')}>
                {group.title}
              </p>
              <div className="space-y-px">
                {group.items.map((item) => (
                  <SidebarLink
                    key={item.to}
                    item={item}
                    collapsed={collapsed}
                    alerts={item.to === '/alerts' ? alerts : null}
                    onNavigate={onClose}
                  />
                ))}
              </div>
            </div>
          ))}
        </nav>

        <UpdateNotice collapsed={collapsed} onNavigate={onClose} />

        <div
          className={cn(
            'flex items-center gap-2.5 border-t border-line px-5 py-4',
            collapsed && 'lg:justify-center lg:px-0',
          )}
          title={collapsed ? (host?.hostname ?? 'Machine locale') : undefined}
        >
          <StatusDot
            tone={online ? 'success' : 'warning'}
            label={online ? 'Collecte système active' : 'Collecte système dégradée'}
          />
          <div className={cn('min-w-0', collapsed && 'lg:hidden')}>
            <p className="truncate font-mono text-[13px] text-text-primary">
              {host?.hostname ?? 'Machine locale'}
            </p>
            <p className="truncate text-xs text-text-muted">
              {host ? osLabel : 'Connexion au Manager…'} · v{APP_VERSION}
            </p>
          </div>
        </div>
      </aside>
    </>
  )
}
