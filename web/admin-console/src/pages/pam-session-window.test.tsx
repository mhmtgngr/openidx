import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, act } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { PamSessionWindow } from './pam-session-window'
import { REPLY_TIMEOUT_MS } from '../lib/pam-session-handoff'
import { postFrom } from '../test/pam-handoff'

describe('PamSessionWindow', () => {
  // Drive what the polled iframe reports as its hash (same technique as the
  // GuacSessionViewer test) so we control the "navigation" without a real frame.
  let currentHash = '#/client/abc'
  // What the console tab that opened this window holds, by launch key. Each
  // entry is answered once, as the real opener does.
  const offered = new Map<string, Record<string, unknown>>()
  const opener = {
    postMessage: vi.fn((msg: { key: string }) => {
      const handoff = offered.get(msg.key)
      if (!handoff) return
      offered.delete(msg.key)
      queueMicrotask(() => postFrom(opener, { type: 'pam-session:handoff', key: msg.key, handoff }))
    }),
  }
  const offer = (key: string, handoff: Record<string, unknown>) => offered.set(key, handoff)
  const setOpener = (value: unknown) =>
    Object.defineProperty(window, 'opener', { configurable: true, writable: true, value })

  beforeEach(() => {
    vi.useFakeTimers()
    currentHash = '#/client/abc'
    offered.clear()
    setOpener(opener)
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      configurable: true,
      get() {
        return { location: { get hash() { return currentHash } } }
      },
    })
  })

  afterEach(() => {
    vi.useRealTimers()
    delete (HTMLIFrameElement.prototype as unknown as Record<string, unknown>).contentWindow
    setOpener(null)
  })

  // Renders and lets the opener's answer arrive.
  async function renderAt(search: string) {
    const view = render(
      <MemoryRouter initialEntries={[`/pam-session${search}`]}>
        <PamSessionWindow />
      </MemoryRouter>,
    )
    await act(async () => {})
    return view
  }

  it('frames the guac url the opener hands over, without web storage', async () => {
    const getItem = vi.spyOn(Storage.prototype, 'getItem')
    offer('k1', { url: 'https://guac/x', title: 'DC01' })
    await renderAt('?k=k1')

    act(() => { vi.advanceTimersByTime(1100) })
    const iframe = document.querySelector('iframe') as HTMLIFrameElement
    expect(iframe).toBeInTheDocument()
    expect(iframe.getAttribute('src')).toBe('https://guac/x')
    expect(screen.queryByText('Session ended')).not.toBeInTheDocument()
    expect(getItem.mock.calls.filter(([k]) => k.startsWith('pam-session:'))).toEqual([])
    getItem.mockRestore()
  })

  it('shows the OpenIDX "Session ended" overlay (not guac chrome) when the session leaves the client route', async () => {
    offer('k2', { url: 'https://guac/x', title: 'DC01' })
    await renderAt('?k=k2')

    // Reach an active client session first.
    act(() => { vi.advanceTimersByTime(1100) })
    expect(document.querySelector('iframe')).toBeInTheDocument()

    // Guac navigates back to its home/manager → the monitor takes over.
    currentHash = '#/'
    act(() => { vi.advanceTimersByTime(1100) })

    expect(screen.getByText('Session ended')).toBeInTheDocument()
    // The guac frame is unmounted — the user can never see guac's chrome.
    expect(document.querySelector('iframe')).not.toBeInTheDocument()
  })

  it('shows the expired card when the opener does not answer', async () => {
    await renderAt('?k=missing')
    expect(screen.getByRole('status')).toHaveTextContent('connecting')
    await act(async () => { await vi.advanceTimersByTimeAsync(REPLY_TIMEOUT_MS) })
    expect(screen.getByText(/this session link has expired/i)).toBeInTheDocument()
    // No frame is ever mounted without a handoff.
    expect(document.querySelector('iframe')).not.toBeInTheDocument()
  })

  it('shows the expired card at once when the opener is gone', async () => {
    setOpener(null)
    offer('gone', { url: 'https://guac/x', title: 'DC01' })
    await renderAt('?k=gone')
    expect(screen.getByText(/this session link has expired/i)).toBeInTheDocument()
    expect(screen.getByText(/keep the console tab open/i)).toBeInTheDocument()
    expect(document.querySelector('iframe')).not.toBeInTheDocument()
  })

  // A launch that never reaches a client route inside the 20s grace window is
  // 'failed'. Which body that card shows is the whole point of the overlay
  // flag: on an overlay launch the broker has no address off the overlay, so a
  // machine without a running client cannot reach it — and the generic card's
  // two guesses ("may be temporary", "may not have access") are both wrong
  // while its Try again would fail identically forever.
  async function failASession(key: string, handoff: Record<string, unknown>) {
    offer(key, handoff)
    currentHash = '#/' // never a client route
    await renderAt('?k=' + key)
    act(() => { vi.advanceTimersByTime(21_000) })
  }

  it('names the client as the cause when an OVERLAY session never connects', async () => {
    await failASession('k3', { url: 'https://ziti-guac/x', title: 'DC01', overlay: true })

    expect(screen.getByText(/couldn't connect to DC01/i)).toBeInTheDocument()
    expect(screen.getByText(/only from a device running the OpenIDX client/i)).toBeInTheDocument()
    // The generic guesses must not be what this user reads.
    expect(screen.queryByText(/may be temporary/i)).not.toBeInTheDocument()
    // The action that actually fixes it is offered, alongside a retry.
    expect(screen.getByRole('button', { name: /set up the client/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /try again/i })).toBeInTheDocument()
  })

  it('keeps the generic body for a DIRECT session, where the client is not the cause', async () => {
    await failASession('k4', { url: 'https://guac/x', title: 'DC01', overlay: false })

    expect(screen.getByText(/may be temporary/i)).toBeInTheDocument()
    expect(screen.queryByText(/OpenIDX client/i)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /set up the client/i })).not.toBeInTheDocument()
  })

  it('treats a handoff with no overlay field as not-overlay', async () => {
    // An opener that predates the field — the message this window always
    // showed is the one it keeps. Guessing "overlay" here would tell a user
    // on a direct session to go install a client they do not need.
    await failASession('k5', { url: 'https://guac/x', title: 'DC01' })

    expect(screen.getByText(/may be temporary/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /set up the client/i })).not.toBeInTheDocument()
  })

  it('does not blame the client when an overlay session ENDED rather than failed', async () => {
    // Reaching a client route and then leaving it is a session that worked.
    offer('k6', { url: 'https://ziti-guac/x', title: 'DC01', overlay: true })
    await renderAt('?k=k6')
    act(() => { vi.advanceTimersByTime(1100) }) // reaches '#/client/abc' → active
    currentHash = '#/'
    act(() => { vi.advanceTimersByTime(1100) }) // → ended

    expect(screen.getByText('Session ended')).toBeInTheDocument()
    expect(screen.queryByText(/OpenIDX client/i)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /set up the client/i })).not.toBeInTheDocument()
  })

  it('draws the server-composed watermark over a live session, out of the way of the pointer', async () => {
    offer('kw', {
      url: 'https://guac/x', title: 'DC01', watermark: 'ops@example.test · session 1234abcd · 2026-11-08 23:00 UTC',
    })
    await renderAt('?k=kw')
    act(() => { vi.advanceTimersByTime(1100) })
    const wm = screen.getByTestId('session-watermark')
    expect(wm).toHaveAttribute('aria-hidden', 'true')
    expect(wm.className).toMatch(/pointer-events-none/)
    expect(wm.textContent).toContain('ops@example.test · session 1234abcd')
  })

  it('draws no watermark when the launch carried none, and none once the session ended', async () => {
    offer('kn', { url: 'https://guac/x', title: 'DC01' })
    await renderAt('?k=kn')
    act(() => { vi.advanceTimersByTime(1100) })
    expect(screen.queryByTestId('session-watermark')).toBeNull()
  })
})
