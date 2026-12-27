import { afterEach, describe, expect, it, vi } from 'vitest'
import { checkForUpdate, getUpdateStatus, requestUpdate } from './updates'

function mockFetch(body: unknown, status = 200) {
  const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }))
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

describe('updates API', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reads the versions, then asks for a check', async () => {
    const fetchMock = mockFetch({ currentVersion: '3.2.4' })
    await expect(getUpdateStatus()).resolves.toEqual({ currentVersion: '3.2.4' })
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/update')
    const checkMock = mockFetch({ currentVersion: '3.2.4' })
    await checkForUpdate()
    expect(checkMock.mock.calls[0]).toEqual([
      '/api/v1/update/check',
      expect.objectContaining({ method: 'POST' }),
    ])
  })

  it('sends the confirmed version only', async () => {
    const fetchMock = mockFetch({ requested: true, version: '4.0.0' }, 202)
    await requestUpdate('4.0.0', '4.0.0')
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/update')
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({
      version: '4.0.0',
      confirmation: '4.0.0',
    })
  })

  it('explains a refusal in French', async () => {
    mockFetch({ error: { code: 'UPDATE_VERSION_CHANGED', message: 'x' } }, 409)
    await expect(requestUpdate('3.3.0', '')).rejects.toThrow("n'est plus la dernière publiée")
  })
})
