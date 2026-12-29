import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  openPamSessionWindow,
  requestPamHandoff,
  OFFER_TIMEOUT_MS,
  REPLY_TIMEOUT_MS,
} from './pam-session-handoff'
import type { PamConnectResult } from './api'
import { fakeSessionWindow, launchKey, postFrom, takeHandoff } from '../test/pam-handoff'

function result(extra: Partial<PamConnectResult> = {}): PamConnectResult {
  return { launch_type: 'guacamole', connect_url: 'https://guac/x?token=t', entry_id: 'e1', ...extra }
}

describe('openPamSessionWindow', () => {
  let win: ReturnType<typeof fakeSessionWindow>

  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
    win = fakeSessionWindow()
    window.open = vi.fn().mockReturnValue(win)
  })
  afterEach(() => vi.useRealTimers())

  const opened = () => (window.open as ReturnType<typeof vi.fn>).mock.calls[0][0] as string

  // The whole point of the wrapper: the connect URL carries a bearer token, so
  // it must never reach the address bar or the browser's history. Both
  // launchers used to make this decision separately and one of them made it
  // the other way.
  it('opens the wrapper, never the token-bearing URL', () => {
    expect(openPamSessionWindow(result(), 'DC01')).toBe(true)
    expect(opened()).toMatch(/^\/pam-session\?k=/)
    expect(opened()).not.toContain('token')
    expect(opened()).not.toContain('guac')
  })

  it('hands the URL and title to the window it opened, on its own origin', () => {
    openPamSessionWindow(result(), 'DC01')
    expect(takeHandoff(win, opened())).toMatchObject({ url: 'https://guac/x?token=t', title: 'DC01' })
    expect(win.postMessage.mock.calls[0][1]).toBe(window.location.origin)
  })

  it('writes nothing to web storage', () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    openPamSessionWindow(result(), 'DC01')
    takeHandoff(win, opened())
    expect(setItem).not.toHaveBeenCalled()
    expect(localStorage.length + sessionStorage.length).toBe(0)
    setItem.mockRestore()
  })

  it('answers once: a second request for the same launch gets nothing', () => {
    openPamSessionWindow(result(), 'DC01')
    expect(takeHandoff(win, opened())).toBeDefined()
    expect(takeHandoff(win, opened())).toBeUndefined()
  })

  it.each([
    ['another window', (key: string) => postFrom(fakeSessionWindow(), { type: 'pam-session:ready', key })],
    ['another origin', (key: string) => postFrom(win, { type: 'pam-session:ready', key }, 'https://other.example')],
    ['another key', () => postFrom(win, { type: 'pam-session:ready', key: 'nope' })],
    ['another message type', (key: string) => postFrom(win, { type: 'hello', key })],
  ])('refuses a request from %s, and still answers the right one', (_name, ask) => {
    openPamSessionWindow(result(), 'DC01')
    ask(launchKey(opened()))
    expect(win.postMessage).not.toHaveBeenCalled()
    expect(takeHandoff(win, opened())).toBeDefined()
  })

  it('forgets a handoff nobody asked for in time', () => {
    vi.useFakeTimers()
    openPamSessionWindow(result(), 'DC01')
    vi.advanceTimersByTime(OFFER_TIMEOUT_MS)
    expect(takeHandoff(win, opened())).toBeUndefined()
  })

  it('gives each launch its own unguessable key', () => {
    openPamSessionWindow(result(), 'DC01')
    openPamSessionWindow(result(), 'DC02')
    const calls = (window.open as ReturnType<typeof vi.fn>).mock.calls
    const keys = calls.map((c) => new URLSearchParams((c[0] as string).split('?')[1]).get('k'))
    expect(new Set(keys).size).toBe(2)
    expect(keys[0]!.length).toBeGreaterThanOrEqual(32)
  })

  // Which failure card the window shows hangs on this one field.
  it.each([
    ['ziti', true],
    ['direct', false],
    ['', false],
    [undefined, false],
  ])('marks reach_mode=%s as overlay=%s', (reachMode, overlay) => {
    openPamSessionWindow(result(reachMode === undefined ? {} : { reach_mode: reachMode }), 'DC01')
    expect(takeHandoff(win, opened())?.overlay).toBe(overlay)
  })

  it('falls back to `url` when the result has no connect_url', () => {
    openPamSessionWindow({ launch_type: 'url', url: 'https://site/', entry_id: 'e1' }, 'Portal')
    expect(takeHandoff(win, opened())?.url).toBe('https://site/')
  })

  it('reports there was nothing to launch rather than opening a blank window', () => {
    expect(openPamSessionWindow({ launch_type: 'guacamole', entry_id: 'e1' }, 'DC01')).toBe(false)
    expect(window.open).not.toHaveBeenCalled()
  })

  it('hands the server-composed watermark to the window, and nothing when there is none', () => {
    openPamSessionWindow(result({ watermark: { text: 'ops · session 1 · now' } }), 'DC01')
    expect(takeHandoff(win, opened())?.watermark).toBe('ops · session 1 · now')
    ;(window.open as ReturnType<typeof vi.fn>).mockClear()
    openPamSessionWindow(result(), 'DC01')
    expect(takeHandoff(win, opened())?.watermark).toBeUndefined()
  })
})

describe('requestPamHandoff', () => {
  const opener = fakeSessionWindow()
  const setOpener = (value: unknown) =>
    Object.defineProperty(window, 'opener', { configurable: true, writable: true, value })

  beforeEach(() => {
    vi.useFakeTimers()
    opener.postMessage.mockClear()
    setOpener(opener)
  })
  afterEach(() => {
    vi.useRealTimers()
    setOpener(null)
  })

  const answer = (key: string, url = 'https://guac/x') => ({
    type: 'pam-session:handoff',
    key,
    handoff: { url, title: 'DC01' },
  })

  it('asks the opener on its own origin, once per key, and takes the answer', async () => {
    const first = requestPamHandoff('r1')
    expect(requestPamHandoff('r1')).toBe(first)
    expect(opener.postMessage).toHaveBeenCalledTimes(1)
    expect(opener.postMessage).toHaveBeenCalledWith(
      { type: 'pam-session:ready', key: 'r1' },
      window.location.origin,
    )
    postFrom(opener, answer('r1'))
    await expect(first).resolves.toMatchObject({ url: 'https://guac/x', title: 'DC01' })
  })

  it('ignores an answer from another window, another origin or for another key', async () => {
    const request = requestPamHandoff('r2')
    postFrom(fakeSessionWindow(), answer('r2', 'https://bad.example/'))
    postFrom(opener, answer('r2', 'https://bad.example/'), 'https://other.example')
    postFrom(opener, answer('other', 'https://bad.example/'))
    postFrom(opener, answer('r2'))
    await expect(request).resolves.toMatchObject({ url: 'https://guac/x' })
  })

  it('gives up when the opener does not answer', async () => {
    const request = requestPamHandoff('r3')
    vi.advanceTimersByTime(REPLY_TIMEOUT_MS)
    postFrom(opener, answer('r3'))
    await expect(request).resolves.toBeNull()
  })

  it('gives up at once when the opener is gone', async () => {
    setOpener(null)
    await expect(requestPamHandoff('r4')).resolves.toBeNull()
    expect(opener.postMessage).not.toHaveBeenCalled()
  })
})
