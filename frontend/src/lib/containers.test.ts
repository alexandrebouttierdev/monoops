import { describe, expect, it } from 'vitest'
import {
  byAttention,
  containerHealth,
  containerStateCounts,
  containerStateDetail,
  exitCode,
  matchesContainerSearch,
  matchesStateFilter,
  needsAttention,
  sortContainers,
} from './containers'

const base = { dockerId: 'abc123', status: 'Up', networks: ['bridge'], ports: [], restartCount: 0 }
const web = { ...base, name: 'web', image: 'nginx:stable', state: 'running', uptimeSeconds: 50 }
const db = {
  ...base,
  name: 'db',
  image: 'postgres:17',
  state: 'exited',
  uptimeSeconds: null,
  restartCount: 3,
}
const cache = { ...base, name: 'cache', image: 'redis', state: 'restarting', uptimeSeconds: 10 }

describe('matchesContainerSearch', () => {
  it('searches name, image, networks and ports case-insensitively', () => {
    expect(matchesContainerSearch(web, 'NGINX')).toBe(true)
    expect(matchesContainerSearch(web, 'bridge')).toBe(true)
    expect(matchesContainerSearch(web, 'postgres')).toBe(false)
    expect(matchesContainerSearch(web, '')).toBe(true)
  })
})

describe('matchesStateFilter', () => {
  it('maps filters to Docker states', () => {
    expect(matchesStateFilter('running', 'running')).toBe(true)
    expect(matchesStateFilter('exited', 'stopped')).toBe(true)
    expect(matchesStateFilter('restarting', 'error')).toBe(true)
    expect(matchesStateFilter('running', 'stopped')).toBe(false)
    expect(matchesStateFilter('dead', 'all')).toBe(true)
  })
})

describe('sortContainers', () => {
  it('sorts without mutating the input', () => {
    const input = [web, db, cache]
    expect(sortContainers(input, 'name').map((c) => c.name)).toEqual(['cache', 'db', 'web'])
    expect(sortContainers(input, 'uptime').map((c) => c.name)).toEqual(['web', 'cache', 'db'])
    expect(sortContainers(input, 'restarts').map((c) => c.name)).toEqual(['db', 'cache', 'web'])
    expect(input.map((c) => c.name)).toEqual(['web', 'db', 'cache'])
  })
})

describe('container states', () => {
  it('reads the health check and the exit code from the Docker status', () => {
    expect(containerHealth('Up 7 hours (healthy)')).toBe('healthy')
    expect(containerHealth('Up 7 hours (unhealthy)')).toBe('unhealthy')
    expect(containerHealth('Up 3 seconds (health: starting)')).toBe('starting')
    expect(containerHealth('Up 7 hours')).toBeNull()
    expect(exitCode('Exited (137) 2 days ago')).toBe(137)
    expect(exitCode('Up 7 hours')).toBeNull()
  })

  it('describes what the state alone does not say', () => {
    expect(containerStateDetail({ state: 'running', status: 'Up 1 hour (unhealthy)' })).toBe(
      'contrôle de santé en échec',
    )
    expect(containerStateDetail({ state: 'exited', status: 'Exited (0) 1 hour ago' })).toBe(
      'code de sortie 0',
    )
    expect(containerStateDetail({ state: 'running', status: 'Up 1 hour' })).toBeNull()
  })

  it('counts the containers per state in a fixed order', () => {
    const states = ['exited', 'running', 'running', 'dead', 'unknown'].map((state) => ({ state }))
    expect(containerStateCounts(states).map(({ state, count }) => [state, count])).toEqual([
      ['running', 2],
      ['dead', 1],
      ['exited', 1],
      ['unknown', 1],
    ])
    expect(containerStateCounts([])).toEqual([])
    expect(containerStateCounts([states[0], states[0]])[0].label).toBe('arrêtés')
  })

  it('lists the containers to check first, a failing health check included', () => {
    const sick = { ...web, name: 'api', status: 'Up 2 hours (unhealthy)' }
    expect(needsAttention(sick)).toBe(true)
    expect(needsAttention(web)).toBe(false)
    expect(byAttention([db, web, sick, cache]).map((c) => c.name)).toEqual([
      'api',
      'cache',
      'web',
      'db',
    ])
  })
})
