import {
  Activity,
  Bell,
  Cable,
  CalendarClock,
  Container,
  Database,
  DatabaseBackup,
  HardDrive,
  History,
  Images,
  LayoutDashboard,
  Network,
  ScrollText,
  Server,
  Settings,
  Users,
  Wrench,
  type LucideIcon,
} from 'lucide-react'

export type NavItem = { label: string; to: string; icon: LucideIcon }
export type NavGroup = { title: string; items: NavItem[] }

const usersItem: NavItem = { label: 'Utilisateurs et accès', to: '/users', icon: Users }

const groups: NavGroup[] = [
  {
    title: 'Supervision',
    items: [
      { label: "Vue d'ensemble", to: '/', icon: LayoutDashboard },
      { label: 'Métriques', to: '/metrics', icon: Activity },
      { label: 'Alertes', to: '/alerts', icon: Bell },
      { label: 'Événements', to: '/events', icon: History },
    ],
  },
  {
    title: 'Machine',
    items: [
      { label: 'Machine', to: '/host', icon: Server },
      { label: 'Stockage', to: '/storage', icon: HardDrive },
      { label: 'Réseau', to: '/network', icon: Network },
      { label: 'Services système', to: '/services', icon: Wrench },
      { label: 'Journaux système', to: '/logs', icon: ScrollText },
      { label: 'Tâches planifiées', to: '/cron', icon: CalendarClock },
      { label: 'Sauvegardes', to: '/backups', icon: DatabaseBackup },
    ],
  },
  {
    title: 'Docker',
    items: [
      { label: 'Conteneurs', to: '/containers', icon: Container },
      { label: 'Images', to: '/images', icon: Images },
      { label: 'Volumes', to: '/volumes', icon: Database },
      { label: 'Réseaux Docker', to: '/networks', icon: Cable },
    ],
  },
  {
    title: 'Administration',
    items: [{ label: 'Configuration', to: '/settings', icon: Settings }],
  },
]

/** Navigation of the signed-in user; the server enforces the same rights. */
export function navigationGroups(rights: { canManageUsers: boolean }): NavGroup[] {
  if (!rights.canManageUsers) return groups
  return groups.map((group) =>
    group.title === 'Administration' ? { ...group, items: [...group.items, usersItem] } : group,
  )
}

/** Name of the section a path belongs to, for the page header. */
export function sectionTitle(pathname: string): string {
  const items = [...groups.flatMap((group) => group.items), usersItem]
  const match = items.find(
    (item) => item.to === pathname || (item.to !== '/' && pathname.startsWith(`${item.to}/`)),
  )
  return match?.label ?? 'MonoOps'
}
