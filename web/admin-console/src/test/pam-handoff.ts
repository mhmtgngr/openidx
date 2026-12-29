import { vi, type Mock } from 'vitest'
import type { PamHandoff } from '../lib/pam-session-handoff'

/** A stand-in for the popped-out session window that `window.open` returns. */
export function fakeSessionWindow() {
  return { postMessage: vi.fn() as Mock }
}

/** Deliver a `message` event to this window as if `source` had posted it. */
export function postFrom(source: unknown, data: unknown, origin = window.location.origin) {
  const event = new MessageEvent('message', { data, origin })
  // jsdom accepts only a real Window as `source` in the constructor.
  Object.defineProperty(event, 'source', { value: source })
  window.dispatchEvent(event)
}

/** The launch key in the URL the session window was opened with. */
export function launchKey(openArg: string) {
  return new URLSearchParams(openArg.split('?')[1]).get('k')!
}

/** Ask for a launch's handoff as its window would, and return the answer. */
export function takeHandoff(
  win: ReturnType<typeof fakeSessionWindow>,
  openArg: string,
): PamHandoff | undefined {
  win.postMessage.mockClear()
  postFrom(win, { type: 'pam-session:ready', key: launchKey(openArg) })
  return win.postMessage.mock.calls[0]?.[0].handoff
}
