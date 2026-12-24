import { parseJwt } from './jwt'
import { resolveOAuthURL } from './oauth-url'

// The console's tokens. The access token lives in this module and nowhere else:
// not in web storage, where any injected script could take it away and keep it.
// The refresh token never reaches a script at all. The OAuth service keeps it in
// an HttpOnly cookie and reads it back at /oauth/console/token, so a reload or a
// second tab gets a new access token without signing in again.

export const OAUTH_CLIENT_ID = import.meta.env.VITE_OAUTH_CLIENT_ID || 'admin-console'

const RENEW_BEFORE_MS = 60_000

let accessToken: string | null = null
let lastActivity = 0
let renewal: Promise<TokenOutcome> | null = null

// 'none' is an answer (nobody is signed in), 'unavailable' is the lack of one.
export type TokenOutcome = 'renewed' | 'none' | 'unavailable'

type Listener = (token: string | null) => void
const listeners = new Set<Listener>()

export function getAccessToken(): string | null {
  return accessToken
}

export function setAccessToken(token: string | null) {
  accessToken = token
  listeners.forEach((listener) => listener(token))
}

export function onAccessToken(listener: Listener): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

async function requestToken(params: Record<string, string>): Promise<TokenOutcome> {
  try {
    const response = await fetch(`${resolveOAuthURL()}/oauth/console/token`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: OAUTH_CLIENT_ID, ...params }),
    })
    if (response.status === 200) {
      setAccessToken((await response.json()).access_token)
      return 'renewed'
    }
    // 204: the browser holds no refresh cookie. 4xx: the grant was refused.
    if (response.status < 500 && response.status !== 429) return 'none'
  } catch (error) {
    console.error('[Auth] Token request failed:', error)
  }
  return 'unavailable'
}

// A code works once, so asking twice for the same one (React mounts twice in
// development) shares the answer.
let exchange: { code: string; outcome: Promise<TokenOutcome> } | null = null

export function exchangeCode(code: string, codeVerifier: string): Promise<TokenOutcome> {
  if (exchange?.code === code) return exchange.outcome
  const outcome = requestToken({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: window.location.origin + '/login',
  })
  exchange = { code, outcome }
  return outcome
}

// Callers that ask while a renewal is under way share it.
export function renewAccessToken(): Promise<TokenOutcome> {
  renewal ??= requestToken({ grant_type: 'refresh_token' }).finally(() => {
    renewal = null
  })
  return renewal
}

// What a page that has just loaded does. A service that is restarting is not a
// sign-out, so an attempt without an answer is repeated briefly.
export async function restoreSession(attempts = 3, pauseMs = 1000): Promise<TokenOutcome> {
  let outcome = await renewAccessToken()
  for (let i = 1; i < attempts && outcome === 'unavailable'; i++) {
    await new Promise((resolve) => setTimeout(resolve, pauseMs))
    outcome = await renewAccessToken()
  }
  return outcome
}

function tokenTimes(token: string): { issued: number; expires: number } {
  const claims = parseJwt(token)
  return { issued: Number(claims?.iat ?? 0) * 1000, expires: Number(claims?.exp ?? 0) * 1000 }
}

// Renews a token that is about to end, for somebody who has used the console
// since it was issued. A page left open and polling is not use: its session is
// allowed to end.
export async function renewIfDue(): Promise<void> {
  if (!accessToken) return
  const { issued, expires } = tokenTimes(accessToken)
  if (expires - Date.now() > RENEW_BEFORE_MS || lastActivity <= issued) return
  if ((await renewAccessToken()) === 'none' && expires <= Date.now()) setAccessToken(null)
}

export function keepAccessTokenFresh(): () => void {
  const active = () => {
    lastActivity = Date.now()
  }
  const events = ['pointerdown', 'keydown'] as const
  events.forEach((event) => window.addEventListener(event, active, { capture: true, passive: true }))
  const timer = setInterval(() => void renewIfDue(), 30_000)
  return () => {
    events.forEach((event) => window.removeEventListener(event, active, { capture: true }))
    clearInterval(timer)
    lastActivity = 0
  }
}

// Versions before this one kept both tokens in localStorage.
export function dropStoredTokens() {
  localStorage.removeItem('token')
  localStorage.removeItem('refresh_token')
}
