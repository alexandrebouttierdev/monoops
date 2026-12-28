import {
  Activity,
  Ban,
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
  List,
  Network,
  Plug,
  Radio,
  ScrollText,
  Server,
  Settings,
  Shield,
  Users,
  Wrench,
  type LucideIcon,
} from 'lucide-react'

export type NavItem = {
  label: string
  to: string
  icon: LucideIcon
  /** Name of the page when the label only makes sense in its group. */
  title?: string
  /** Not the current section on its sub-pages: they have their own entry. */
  exact?: boolean
}
export type NavGroup = { title: string; items: NavItem[] }

const usersItem: NavItem = { label: 'Utilisateurs et accès', to: '/users', icon: Users }
const crowdSecItem: NavItem = { label: 'CrowdSec', to: '/security/crowdsec', icon: Ban }
const suricataItem: NavItem = { label: 'Suricata', to: '/security/suricata', icon: Radio }

const groups: NavGroup[] = [
  {
    title: 'Supervision',
    items: [
      { label: "Vue d'ensemble", to: '/', icon: LayoutDashboard, exact: true },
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
    title: 'Sécurité',
    items: [
      { label: 'Synthèse', title: 'Sécurité', to: '/security', icon: Shield, exact: true },
      {
        label: 'Événements',
        title: 'Événements de sécurité',
        to: '/security/events',
        icon: List,
      },
      { label: 'Sources', title: 'Sources de sécurité', to: '/security/sources', icon: Plug },
    ],
  },
  {
    title: 'Administration',
    items: [{ label: 'Configuration', to: '/settings', icon: Settings }],
  },
]

/**
 * Navigation of the signed-in user; the server enforces the same rights. The
 * page of a security tool appears with its first source.
 */
export function navigationGroups(options: {
  canManageUsers: boolean
  tools: { crowdsec: boolean; suricata: boolean }
}): NavGroup[] {
  const toolItems = [
    ...(options.tools.crowdsec ? [crowdSecItem] : []),
    ...(options.tools.suricata ? [suricataItem] : []),
  ]
  return groups.map((group) => {
    if (group.title === 'Administration' && options.canManageUsers)
      return { ...group, items: [...group.items, usersItem] }
    if (group.title === 'Sécurité')
      return {
        ...group,
        items: [...group.items.slice(0, 2), ...toolItems, ...group.items.slice(2)],
      }
    return group
  })
}

/** Name of the section a path belongs to, for the page header. */
export function sectionTitle(pathname: string): string {
  const items = [...groups.flatMap((group) => group.items), usersItem, crowdSecItem, suricataItem]
  const match = items.find(
    (item) => item.to === pathname || (!item.exact && pathname.startsWith(`${item.to}/`)),
  )
  return match?.title ?? match?.label ?? 'MonoOps'
}
