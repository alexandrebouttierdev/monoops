import { describe, expect, it } from 'vitest'
import { newSourceValues } from '../lib/securitySource'
import {
  crossesNetworkInClear,
  securitySourceSchema,
  type SecuritySourceValues,
} from './securitySource'

function issues(values: Partial<SecuritySourceValues>, secretKept = false): string[] {
  const result = securitySourceSchema({ secretKept: () => secretKept, directories: [] }).safeParse({
    ...newSourceValues(),
    name: 'LAPI',
    secret: 'x',
    ...values,
  })
  return result.success ? [] : result.error.issues.map((issue) => issue.path.join('.'))
}

describe('security source schema', () => {
  it('asks for what the access needs', () => {
    expect(issues({})).toEqual([])
    expect(issues({ name: ' ', machineId: ' ' })).toEqual(['name', 'machineId'])
    expect(issues({ access: 'bouncer', machineId: '' })).toEqual([])
  })

  it('accepts an empty secret only when the stored one still serves', () => {
    expect(issues({ secret: '' })).toEqual(['secret'])
    expect(issues({ secret: '' }, true)).toEqual([])
  })

  it('asks before a secret crosses the network in clear', () => {
    expect(crossesNetworkInClear('http://127.0.0.1:8080')).toBe(false)
    expect(crossesNetworkInClear('http://localhost:8080')).toBe(false)
    expect(crossesNetworkInClear('http://[::1]:8080')).toBe(false)
    expect(crossesNetworkInClear('https://192.0.2.20:8080')).toBe(false)
    expect(crossesNetworkInClear('http://192.0.2.20:8080')).toBe(true)
    // A name that only looks like this machine.
    expect(crossesNetworkInClear('http://127.0.0.1.example.org')).toBe(true)
    expect(issues({ url: 'http://crowdsec:8080' })).toEqual(['allowPlainHttp'])
    expect(issues({ url: 'http://crowdsec:8080', allowPlainHttp: true })).toEqual([])
  })

  it('refuses another scheme, a useless certificate and an interval out of bounds', () => {
    expect(issues({ url: 'ftp://crowdsec' })).toEqual(['url'])
    expect(issues({ url: 'crowdsec:8080' })).toEqual(['url'])
    expect(issues({ caCertificate: '-----BEGIN' })).toEqual(['caCertificate'])
    expect(issues({ intervalSeconds: '29' })).toEqual(['intervalSeconds'])
    expect(issues({ intervalSeconds: '3601' })).toEqual(['intervalSeconds'])
  })
})
