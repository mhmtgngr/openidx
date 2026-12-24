import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  dropStoredTokens,
  exchangeCode,
  getAccessToken,
  keepAccessTokenFresh,
  renewAccessToken,
  renewIfDue,
  restoreSession,
  setAccessToken,
} from './access-token'

const now = new Date('2026-01-01T12:00:00Z')
function jwt(issuedAgo: number, expiresIn: number) {
  const at = Math.floor(now.getTime() / 1000)
  return `h.${btoa(JSON.stringify({ iat: at - issuedAgo, exp: at + expiresIn }))}.s`
}
const answer = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status })

const fetchMock = vi.fn()
let stop: () => void

describe('the console access token', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now })
    fetchMock.mockReset()
    localStorage.clear()
    sessionStorage.clear()
    vi.stubGlobal('fetch', fetchMock)
    vi.spyOn(console, 'error').mockImplementation(() => {})
    stop = keepAccessTokenFresh()
  })
  afterEach(() => {
    stop()
    setAccessToken(null)
    localStorage.clear()
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('stays out of web storage, and the page sends no refresh token', async () => {
    fetchMock.mockImplementation(async () => answer(200, { access_token: 'fresh' }))
    expect(await exchangeCode('code-1', 'verifier')).toBe('renewed')
    expect(await renewAccessToken()).toBe('renewed')
    expect(getAccessToken()).toBe('fresh')
    expect(localStorage.length + sessionStorage.length).toBe(0)
    for (const [url, init] of fetchMock.mock.calls) {
      expect(url).toMatch(/\/oauth\/console\/token$/)
      expect(init.credentials).toBe('include')
      expect(init.body.has('refresh_token')).toBe(false)
    }
  })

  it('removes what an earlier version stored', () => {
    localStorage.setItem('token', 'a')
    localStorage.setItem('refresh_token', 'b')
    localStorage.setItem('selected_org_slug', 'globex')
    dropStoredTokens()
    expect(Object.keys(localStorage)).toEqual(['selected_org_slug'])
  })

  it('shares one request among callers', async () => {
    fetchMock.mockImplementation(async () => answer(200, { access_token: 'fresh' }))
    await Promise.all([renewAccessToken(), renewAccessToken()])
    await Promise.all([exchangeCode('code-2', 'v'), exchangeCode('code-2', 'v')])
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it.each([
    ['ending and in use', 30, true, 1],
    ['ending, page only left open', 30, false, 0],
    ['not ending', 600, true, 0],
  ])('renews a token that is %s: %#', async (_case, expiresIn, used, calls) => {
    fetchMock.mockImplementation(async () => answer(200, { access_token: 'fresh' }))
    setAccessToken(jwt(600, expiresIn))
    if (used) window.dispatchEvent(new Event('pointerdown'))
    await renewIfDue()
    expect(fetchMock).toHaveBeenCalledTimes(calls)
  })

  it('keeps a token that still works when the service does not answer', async () => {
    const token = jwt(600, 30)
    setAccessToken(token)
    window.dispatchEvent(new Event('keydown'))
    fetchMock.mockImplementation(async () => answer(503))
    await renewIfDue()
    expect(getAccessToken()).toBe(token)
  })

  it('a load repeats only an attempt that got no answer', async () => {
    fetchMock.mockImplementationOnce(async () => answer(503))
    fetchMock.mockImplementationOnce(async () => answer(200, { access_token: 'fresh' }))
    const restored = restoreSession()
    await vi.advanceTimersByTimeAsync(1000)
    expect(await restored).toBe('renewed')
    fetchMock.mockClear()
    fetchMock.mockImplementation(async () => answer(204))
    expect(await restoreSession()).toBe('none')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

// The next page that needs the token must not go back to storing it.
it('no source file keeps a token in web storage', () => {
  const root = join(__dirname, '..')
  const bad = (readdirSync(root, { recursive: true }) as string[])
    .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && !f.endsWith('access-token.ts'))
    .filter((f) => /(local|session)Storage\.\w+Item\(\s*['"`](access_|refresh_|id_)?token['"`]/.test(readFileSync(join(root, f), 'utf8')))
  expect(bad).toEqual([])
})
