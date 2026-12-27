import { describe, expect, it } from 'vitest'
import { navigationGroups, sectionTitle } from './navigation'

const links = (canManageUsers: boolean) =>
  navigationGroups({ canManageUsers }).flatMap((group) => group.items.map((item) => item.to))

describe('navigationGroups', () => {
  it('shows the user management only to who may use it', () => {
    expect(links(false)).not.toContain('/users')
    expect(links(true)).toContain('/users')
  })

  it('links every section once', () => {
    expect(new Set(links(true)).size).toBe(17)
    expect(links(true)).toHaveLength(17)
  })
})

describe('sectionTitle', () => {
  it('names the section of a page and of its sub-pages', () => {
    expect(sectionTitle('/')).toBe("Vue d'ensemble")
    expect(sectionTitle('/containers/abc')).toBe('Conteneurs')
    expect(sectionTitle('/networks')).toBe('Réseaux Docker')
    expect(sectionTitle('/unknown')).toBe('MonoOps')
  })
})
