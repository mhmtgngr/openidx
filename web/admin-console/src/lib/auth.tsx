import { createContext, useContext, useEffect, useState, ReactNode } from 'react'
import { setAuthInitializing, setAuthExpiredHandler } from './api'
import { resolveOAuthURL } from './oauth-url'
import { parseJwt } from './jwt'
import {
  OAUTH_CLIENT_ID,
  dropStoredTokens,
  exchangeCode,
  getAccessToken,
  keepAccessTokenFresh,
  onAccessToken,
  restoreSession,
  setAccessToken,
} from './access-token'
import { SessionExpiredDialog } from '../components/session-expired-dialog'
import { StepUpDialog } from '../components/step-up-dialog'

interface User {
  id: string
  email: string
  name: string
  roles: string[]
  groups: string[]
  permissions: string[]
  // The organization the access token was minted in (its signed org_id). The
  // roles above are held there; a super_admin is a platform admin only when
  // this is the default organization (lib/platform-admin.ts).
  orgId: string
}

function userFromClaims(parsed: Record<string, unknown>): User {
  return {
    id: (parsed.sub as string) || '',
    email: (parsed.email as string) || '',
    name: (parsed.name as string) || (parsed.preferred_username as string) || '',
    roles: (parsed.roles as string[]) || [],
    groups: (parsed.groups as string[]) || [],
    permissions: (parsed.permissions as string[]) || [],
    orgId: typeof parsed.org_id === 'string' ? parsed.org_id : '',
  }
}

interface AuthContextType {
  isAuthenticated: boolean
  isLoading: boolean
  user: User | null
  token: string | null
  login: () => void
  logout: () => void
  hasRole: (role: string) => boolean
  hasPermission: (resource: string, action: string) => boolean
}

const AuthContext = createContext<AuthContextType | undefined>(undefined)

export const OAUTH_URL = resolveOAuthURL()
export { OAUTH_CLIENT_ID }

// Generate PKCE code verifier and challenge
function generateCodeVerifier(): string {
  const array = new Uint8Array(32)
  crypto.getRandomValues(array)
  return btoa(String.fromCharCode.apply(null, Array.from(array)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

async function generateCodeChallenge(verifier: string): Promise<{ challenge: string; method: 'S256' | 'plain' }> {
  // PKCE S256 requires crypto.subtle, which is ONLY available in a secure
  // context (HTTPS, or http://localhost). In an insecure context it is
  // undefined. Previously we fell back to the plain verifier as the challenge
  // but still told the server method=S256 — the server then computed
  // SHA256(verifier) and compared it to the plain verifier, which never matches,
  // so the token exchange failed and LOGIN WAS IMPOSSIBLE on any non-HTTPS /
  // non-localhost deployment. Return the method we actually used so the caller
  // sends a consistent code_challenge_method.
  if (!crypto.subtle) {
    console.warn('[Auth] crypto.subtle unavailable (insecure context) — using PKCE method=plain. Serve the console over HTTPS to use S256.')
    return { challenge: verifier, method: 'plain' }
  }

  try {
    const encoder = new TextEncoder()
    const data = encoder.encode(verifier)
    const digest = await crypto.subtle.digest('SHA-256', data)
    const challenge = btoa(String.fromCharCode.apply(null, Array.from(new Uint8Array(digest))))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '')
    return { challenge, method: 'S256' }
  } catch (error) {
    // A SubtleCrypto failure is rare, but if it happens fall back to plain and
    // report method=plain so the challenge and method stay consistent.
    console.error('[Auth] Failed to generate S256 challenge, falling back to plain:', error)
    return { challenge: verifier, method: 'plain' }
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  const [isLoading, setIsLoading] = useState(true)
  const [user, setUser] = useState<User | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const [sessionExpired, setSessionExpired] = useState(false)

  useEffect(() => {
    setAuthExpiredHandler(() => setSessionExpired(true))
    return () => setAuthExpiredHandler(null)
  }, [])

  // The token is renewed outside React too; the context follows it.
  useEffect(
    () =>
      onAccessToken((next) => {
        const claims = next ? parseJwt(next) : null
        setToken(claims ? next : null)
        setUser(claims ? userFromClaims(claims) : null)
        setIsAuthenticated(claims !== null)
      }),
    []
  )

  useEffect(() => keepAccessTokenFresh(), [])

  useEffect(() => {
    initOpenIDXAuth()
  }, [])

  // OpenIDX OAuth authentication
  const initOpenIDXAuth = async () => {
    dropStoredTokens()
    const url = new URL(window.location.href)
    const code = url.searchParams.get('code')

    if (code) {
      // Back from the OAuth service with a code.
      const outcome = await exchangeCode(code, sessionStorage.getItem('pkce_code_verifier') || '')
      if (outcome === 'renewed') {
        sessionStorage.removeItem('pkce_code_verifier')
        url.searchParams.delete('code')
        url.searchParams.delete('state')
        window.history.replaceState({}, '', url.pathname)
      } else {
        console.error('[Auth] Token exchange failed')
      }
    } else if (!getAccessToken()) {
      // A page that has just loaded holds no token. The cookie may bring one.
      await restoreSession()
    }

    setAuthInitializing(false)
    setIsLoading(false)
  }

  const login = async () => {
    // OpenIDX OAuth login with PKCE
    const codeVerifier = generateCodeVerifier()
    const { challenge: codeChallenge, method: codeChallengeMethod } = await generateCodeChallenge(codeVerifier)
    sessionStorage.setItem('pkce_code_verifier', codeVerifier)

    const authUrl = new URL(`${OAUTH_URL}/oauth/authorize`)
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('client_id', OAUTH_CLIENT_ID)
    authUrl.searchParams.set('redirect_uri', window.location.origin + '/login')
    authUrl.searchParams.set('scope', 'openid profile email')
    authUrl.searchParams.set('code_challenge', codeChallenge)
    // Send the method that MATCHES the challenge we generated (S256 in a secure
    // context, plain otherwise) so backend PKCE verification succeeds.
    authUrl.searchParams.set('code_challenge_method', codeChallengeMethod)

    window.location.href = authUrl.toString()
  }

  const logout = async () => {
    // Server-side logout: ends the sessions and refresh tokens, and clears the
    // cookies this page cannot.
    const currentToken = getAccessToken()
    try {
      await fetch(`${OAUTH_URL}/oauth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          ...(currentToken ? { Authorization: `Bearer ${currentToken}` } : {}),
        },
        body: new URLSearchParams(currentToken ? { id_token_hint: currentToken } : {}),
      })
    } catch {
      // Proceed with local logout even if server call fails
    }

    sessionStorage.removeItem('pkce_code_verifier')
    setAccessToken(null)
    window.location.href = window.location.origin + '/login'
  }

  const hasRole = (role: string) => {
    return user?.roles.includes(role) || false
  }

  const hasPermission = (resource: string, action: string) => {
    if (user?.roles.includes('admin')) return true
    return user?.permissions.includes(`${resource}:${action}`) || false
  }

  return (
    <AuthContext.Provider
      value={{
        isAuthenticated,
        isLoading,
        user,
        token,
        login,
        logout,
        hasRole,
        hasPermission,
      }}
    >
      {children}
      <StepUpDialog />
      <SessionExpiredDialog open={sessionExpired} onSignIn={login} />
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}

// Export PKCE functions for use in login component
export { generateCodeVerifier, generateCodeChallenge }
