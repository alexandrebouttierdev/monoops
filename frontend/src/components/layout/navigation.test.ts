import { describe, expect, it } from 'vitest'
import { navigationGroups, sectionTitle } from './navigation'

const links = (canManageUsers: boolean, hasCrowdSec = false) =>
  navigationGroups({ canManageUsers, hasCrowdSec }).flatMap((group) =>
    group.items.map((item) => item.to),
  )

describe('navigationGroups', () => {
  it('shows the user management only to who may use it', () => {
    expect(links(false)).not.toContain('/users')
    expect(links(true)).toContain('/users')
  })

  it('shows the page of CrowdSec with its first source', () => {
    expect(links(false)).not.toContain('/security/crowdsec')
    expect(links(false, true)).toContain('/security/crowdsec')
  })

  it('links every section once', () => {
    expect(new Set(links(true, true)).size).toBe(21)
    expect(links(true, true)).toHaveLength(21)
  })
})

describe('sectionTitle', () => {
  it('names the section of a page and of its sub-pages', () => {
    expect(sectionTitle('/')).toBe("Vue d'ensemble")
    expect(sectionTitle('/containers/abc')).toBe('Conteneurs')
    expect(sectionTitle('/networks')).toBe('Réseaux Docker')
    expect(sectionTitle('/security')).toBe('Sécurité')
    expect(sectionTitle('/security/events')).toBe('Événements de sécurité')
    expect(sectionTitle('/security/sources/new')).toBe('Sources de sécurité')
    expect(sectionTitle('/unknown')).toBe('MonoOps')
  })
})
