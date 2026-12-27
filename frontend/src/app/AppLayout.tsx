import { Outlet } from 'react-router-dom'
import { AppSidebar } from '../components/layout/AppSidebar'
import { TopBar } from '../components/layout/TopBar'
import { useNavigationPanel } from '../hooks/useNavigationPanel'
import { useScrollToTopOnNavigation } from '../hooks/useScrollToTopOnNavigation'
import { useSidebarCollapsed } from '../hooks/useSidebarCollapsed'
import { cn } from '../lib/cn'

export function AppLayout() {
  const { open, panelRef, show, close } = useNavigationPanel()
  const { collapsed, toggle } = useSidebarCollapsed()
  useScrollToTopOnNavigation()

  return (
    <div className="min-h-screen bg-background">
      <a
        href="#contenu"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-on-accent"
      >
        Aller au contenu
      </a>
      <AppSidebar
        open={open}
        panelRef={panelRef}
        collapsed={collapsed}
        onClose={close}
        onToggleCollapsed={toggle}
      />
      <div
        className={cn(
          'min-h-screen transition-[padding] duration-200',
          collapsed ? 'lg:pl-16' : 'lg:pl-60',
        )}
      >
        <TopBar onOpenMenu={show} />
        <main
          id="contenu"
          className="mx-auto w-full max-w-[1480px] px-4 py-6 sm:px-6 lg:px-8 lg:pb-10 lg:pt-[26px]"
        >
          <Outlet />
        </main>
      </div>
    </div>
  )
}
