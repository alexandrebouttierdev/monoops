import { describe, expect, it } from 'vitest'
import { navigationGroups, sectionTitle } from './navigation'

const links = (canManageUsers: boolean, tools = { crowdsec: false, suricata: false }) =>
  navigationGroups({ canManageUsers, tools }).flatMap((group) => group.items.map((item) => item.to))

describe('navigationGroups', () => {
  it('shows the user management only to who may use it', () => {
    expect(links(false)).not.toContain('/users')
    expect(links(true)).toContain('/users')
  })

  it('shows the page of a tool with its first source', () => {
    const tools = (crowdsec: boolean, suricata: boolean) =>
      links(false, { crowdsec, suricata }).filter((to) => /crowdsec|suricata/.test(to))
    expect(tools(false, false)).toEqual([])
    expect(tools(false, true)).toEqual(['/security/suricata'])
    expect(tools(true, true)).toEqual(['/security/crowdsec', '/security/suricata'])
  })

  it('links every section once', () => {
    const all = links(true, { crowdsec: true, suricata: true })
    expect(new Set(all).size).toBe(22)
    expect(all).toHaveLength(22)
  })
})

describe('sectionTitle', () => {
  it('names the section of a page and of its sub-pages', () => {
    expect(sectionTitle('/')).toBe("Vue d'ensemble")
    expect(sectionTitle('/containers/abc')).toBe('Conteneurs')
    expect(sectionTitle('/networks')).toBe('Réseaux Docker')
    expect(sectionTitle('/security')).toBe('Sécurité')
    expect(sectionTitle('/security/events')).toBe('Événements de sécurité')
    expect(sectionTitle('/security/suricata')).toBe('Suricata')
    expect(sectionTitle('/security/sources/new')).toBe('Sources de sécurité')
    expect(sectionTitle('/unknown')).toBe('MonoOps')
  })
})
