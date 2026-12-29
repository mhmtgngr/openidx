import type { PamConnectResult } from './api'

/**
 * Opening a brokered PAM session, in the one place that decides how.
 *
 * There are two launchers — the Connections page and the Quick links section —
 * and they used to disagree about the same URL. The Connections page opens a
 * chrome-less `/pam-session` wrapper and hands the connect URL off to it
 * out-of-band, for two reasons it states in its own comment:
 * the URL carries a bearer token, so it must not reach the address bar or
 * browser history; and on failure the user must see OpenIDX messaging rather
 * than Guacamole's home/connection-manager. Quick links called
 * `window.open(url)` with the raw URL, which does neither.
 *
 * Nothing about a quick link makes those reasons weaker — it is the same token
 * and the same broker — so both now come through here.
 *
 * The handoff never touches web storage. The session window asks the window
 * that opened it (`postMessage`), and the opener answers once, only to the
 * window it opened, only on the console's own origin, and only for a short
 * while. The URL is otherwise held in memory.
 */

/** What the opener tells the session window. */
export interface PamHandoff {
  url: string
  title?: string
  overlay?: boolean
  watermark?: string
}

const READY = 'pam-session:ready'
const HANDOFF = 'pam-session:handoff'

/** How long the opener keeps a handoff for a window that has not asked yet. */
export const OFFER_TIMEOUT_MS = 60_000
/** How long the session window waits for the opener's answer. */
export const REPLY_TIMEOUT_MS = 5_000

/** An unguessable key for one launch. */
function randomHandoffKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * Open `res`'s session in its own wrapper window. Returns false when the result
 * carries no URL, so the caller can say "nothing to launch" in its own words.
 *
 * `overlay` is derived here rather than by each caller, because it decides
 * which failure card the window shows: an overlay launch that never connects
 * means the OpenIDX client is not running on this machine — the URL resolves
 * only for a member of the overlay — and the generic card's guesses ("may be
 * temporary", "you may not have access") are both wrong for it. A launch whose
 * reach mode is absent or anything but ziti keeps the generic card.
 */
export function openPamSessionWindow(res: PamConnectResult, title: string): boolean {
  const url = res.connect_url || res.url
  if (!url) return false

  const key = randomHandoffKey()
  const win = window.open('/pam-session?k=' + key, '_blank')
  // A blocked popup returns no window, and then there is nobody to tell.
  // The window cannot ask before this listens: its messages are queued behind
  // the current task.
  if (win) {
    offerHandoff(win, key, {
      url,
      title,
      overlay: res.reach_mode === 'ziti',
      watermark: res.watermark?.text,
    })
  }
  return true
}

/** Answer the first matching request from `win`, then forget the handoff. */
function offerHandoff(win: Window, key: string, handoff: PamHandoff) {
  const origin = window.location.origin
  const stop = () => {
    window.clearTimeout(timer)
    window.removeEventListener('message', onMessage)
  }
  const onMessage = (event: MessageEvent) => {
    if (event.source !== win || event.origin !== origin) return
    if (event.data?.type !== READY || event.data.key !== key) return
    stop()
    win.postMessage({ type: HANDOFF, key, handoff }, origin)
  }
  const timer = window.setTimeout(stop, OFFER_TIMEOUT_MS)
  window.addEventListener('message', onMessage)
}

const requests = new Map<string, Promise<PamHandoff | null>>()

/**
 * Called in the session window: ask the opener for the handoff of `key`.
 * Resolves to null when there is no opener or it does not answer — the console
 * tab was closed or reloaded, or this key was already used. Repeated calls in
 * one document share one request, because the opener answers only once.
 */
export function requestPamHandoff(key: string): Promise<PamHandoff | null> {
  let request = requests.get(key)
  if (!request) {
    request = askOpener(key)
    requests.set(key, request)
  }
  return request
}

function askOpener(key: string): Promise<PamHandoff | null> {
  const opener = window.opener as Window | null
  if (!key || !opener) return Promise.resolve(null)
  const origin = window.location.origin
  return new Promise((resolve) => {
    const finish = (result: PamHandoff | null) => {
      window.clearTimeout(timer)
      window.removeEventListener('message', onMessage)
      resolve(result)
    }
    const onMessage = (event: MessageEvent) => {
      if (event.source !== opener || event.origin !== origin) return
      if (event.data?.type !== HANDOFF || event.data.key !== key) return
      const handoff = event.data.handoff as PamHandoff | undefined
      finish(typeof handoff?.url === 'string' && handoff.url ? handoff : null)
    }
    const timer = window.setTimeout(() => finish(null), REPLY_TIMEOUT_MS)
    window.addEventListener('message', onMessage)
    opener.postMessage({ type: READY, key }, origin)
  })
}
