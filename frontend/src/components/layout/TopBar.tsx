import { Bell, Menu, Moon, RefreshCw, Sun } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import { useOpenAlerts } from '../../hooks/useOpenAlerts'
import { useRefreshAll } from '../../hooks/useRefreshAll'
import { cn } from '../../lib/cn'
import { refreshChoices, useRefreshControl } from '../../lib/refresh'
import { useTheme } from '../../lib/theme'
import { Select } from '../ui/Select'
import { ConnectionStatus } from './ConnectionStatus'
import { sectionTitle } from './navigation'
import { ProfileMenu } from './ProfileMenu'

const iconButton =
  'relative inline-flex h-8 w-8 items-center justify-center rounded-md text-text-secondary transition-colors hover:bg-elevated hover:text-text-primary'

export function TopBar({ onOpenMenu }: { onOpenMenu: () => void }) {
  const { interval, setInterval } = useRefreshControl()
  const { refresh, refreshing } = useRefreshAll()
  const { theme, toggleTheme } = useTheme()
  const { pathname } = useLocation()
  const { activeCount, hasCritical } = useOpenAlerts()
  const themeLabel = theme === 'dark' ? 'Activer le thème clair' : 'Activer le thème sombre'
  const alertsLabel =
    activeCount > 0 ? `Alertes, ${activeCount} ouvertes` : 'Alertes, aucune ouverte'

  return (
    <header className="sticky top-0 z-30 flex h-[60px] items-center justify-between gap-3 border-b border-line bg-background px-3 sm:px-6 lg:px-8">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMenu}
          className={cn(iconButton, 'shrink-0 lg:hidden')}
          aria-label="Ouvrir le menu"
        >
          <Menu className="h-5 w-5" />
        </button>
        <span className="hidden truncate text-[15px] font-semibold tracking-[-0.01em] text-text-primary sm:block">
          {sectionTitle(pathname)}
        </span>
        <ConnectionStatus />
      </div>

      <div className="flex shrink-0 items-center gap-1">
        <button
          type="button"
          onClick={refresh}
          disabled={refreshing}
          className={iconButton}
          aria-label="Actualiser maintenant"
          title="Actualiser maintenant"
        >
          <RefreshCw className={cn('h-4 w-4', refreshing && 'animate-spin')} />
        </button>
        <div className="mr-1.5 hidden md:block">
          <Select
            aria-label="Fréquence de rafraîchissement"
            value={interval}
            onChange={(event) => setInterval(Number(event.target.value))}
            compact
            className="w-[100px]"
          >
            {refreshChoices.map((choice) => (
              <option key={choice.value} value={choice.value}>
                {choice.value === 0 ? 'Pause' : `Auto ${choice.label}`}
              </option>
            ))}
          </Select>
        </div>

        <Link to="/alerts" className={iconButton} aria-label={alertsLabel} title={alertsLabel}>
          <Bell className="h-4 w-4" />
          {activeCount > 0 && (
            <span
              className={cn(
                'absolute right-1 top-1 h-2.5 w-2.5 rounded-full border-2 border-background',
                hasCritical ? 'bg-danger' : 'bg-warning',
              )}
              aria-hidden="true"
            />
          )}
        </Link>

        <button
          type="button"
          onClick={toggleTheme}
          className={iconButton}
          aria-label={themeLabel}
          title={themeLabel}
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <ProfileMenu />
      </div>
    </header>
  )
}
