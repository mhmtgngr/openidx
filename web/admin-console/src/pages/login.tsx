import { useEffect, useState, useRef, useCallback } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Shield, AlertCircle, Loader2, Globe, ArrowLeft, KeyRound, Smartphone, Mail, Phone, Check, Bell } from 'lucide-react'
import { Button } from '../components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Checkbox } from '../components/ui/checkbox'
import { useAuth, generateCodeVerifier, generateCodeChallenge } from '../lib/auth'
import { api, baseURL, IdentityProvider } from '../lib/api'
import { signInGet, signInPost } from '../lib/sign-in-client'
import { getProviderIcon } from '../components/icons/social-providers'
import { decodeCredentialRequestOptions, serializeAssertionResponse, type PublicKeyCredentialRequestOptionsJSON } from '../lib/webauthn'
import { QRCodeSVG } from 'qrcode.react'
import { LanguageSwitcher } from '../components/language-switcher'
import { AuthCardFooter, PoweredBy } from '../components/auth-card-footer'
import { TurnstileChallenge } from '../components/turnstile-challenge'
import { MfaInlineEnroll } from '../components/mfa-inline-enroll'
import { PasswordChangeStep } from '../components/password-change-step'

interface MFAOption {
  method: string
  label: string
  icon: React.ReactNode
}

// ConsentChallenge is what /oauth/login (and every other completion endpoint)
// answers instead of a redirect_url when the application requires the user's
// approval for the requested scopes (application_sso_settings.require_consent)
// and none is on record. The decision goes back to POST /oauth/consent.
interface ConsentChallenge {
  consent_session: string
  client_id: string
  client_name: string
  scopes: string[]
}

// EnrollmentDue is the notice an MFA policy that requires particular methods
// attaches to a sign-in by a user who has none of them (evaluateMFA): which
// methods, and by when; or, when overdue, that the time has passed and a
// bypass code let them in to add one.
interface EnrollmentDue {
  methods: string[]
  deadline: string
  overdue?: boolean
}

// PushUnseen is the server's notice that the user's only second factor is a
// phone nobody has seen within PUSH_DEVICE_STALE_DAYS (or one the system has
// disabled), and which other methods this challenge offers instead.
interface PushUnseen {
  last_seen_at?: string
  stale_days: number
  disabled?: boolean
  fallbacks: string[]
}

// linkErrors maps the reasons a sign-in link (handleMagicLinkVerify), or a
// sign-in through a social or enterprise identity provider
// (externalSignInNeedsMore), is sent back to this page with to what the page
// says.
const linkErrors: Record<string, string> = {
  sso_mfa_enrollment_required: 'login.errors.ssoNeedsEnrollment',
  sso_high_risk_login: 'login.errors.ssoRefusedRisk',
  concurrent_session_limit: 'login.errors.sessionLimit',
  sso_sign_in_failed: 'login.errors.ssoFailed',
  account_inactive: 'login.errors.accountInactive',
  sso_nonce_mismatch: 'login.errors.ssoNonceMismatch',
  sso_idp_error: 'login.errors.ssoIdpError',
  sso_user_not_found: 'login.errors.ssoUserNotFound',
  sso_partner_not_registered: 'login.errors.ssoPartnerNotRegistered',
  mfa_required: 'login.errors.linkNeedsSecondFactor',
  mfa_enrollment_required: 'login.errors.linkNeedsEnrollment',
  high_risk_login: 'login.errors.linkRefusedRisk',
  invalid_magic_link: 'login.errors.linkInvalid',
  session_expired: 'login.errors.linkSessionExpired',
  temporarily_unavailable: 'login.errors.linkUnavailable',
}

// The factor names this page knows how to render and to start. A sign-in through
// an identity provider hands the offered methods back in the query string, so the
// list the browser reads is the browser's own copy of a hint -- and it is only a
// hint. The authoritative list is pinned to the MFA session when it is created,
// and `mfaMethodPermitted` (internal/oauth/mfa_session.go) is what refuses a
// factor the challenge was not issued for, at all four endpoints that consume it.
//
// Reading the hint through this vocabulary is still worth doing: an unrecognised
// value used to fall through `getMfaMethodInfo` and render a button labelled with
// whatever the parameter said, and what the UI branches on is now a constant from
// this file rather than a string out of the URL.
const KNOWN_MFA_METHODS = ['totp', 'sms', 'email', 'webauthn', 'push', 'backup', 'bypass'] as const

type KnownMfaMethod = (typeof KNOWN_MFA_METHODS)[number]

// knownMfaMethods keeps the order the server offered and drops everything else.
const knownMfaMethods = (raw: string): KnownMfaMethod[] =>
  raw
    .split(',')
    .map((m) => KNOWN_MFA_METHODS.find((known) => known === m.trim()))
    .filter((m): m is KnownMfaMethod => m !== undefined)

// SecondFactorAnswer is a first factor's response when the sign-in needs more.
interface SecondFactorAnswer {
  enroll_session?: string
  methods?: string[]
  mfa_required?: boolean
  mfa_session?: string
  mfa_methods?: string[]
  mfa_enrollment_due?: EnrollmentDue
  mfa_push_unseen?: PushUnseen
  can_trust_browser?: boolean
}

// AuthResult is the completion shape shared by every authentication path.
interface AuthResult {
  password_change_required?: boolean
  password_change_session?: string
  concurrent_limit_reached?: boolean
  active_sessions?: any[]
  login_session?: string
  redirect_url?: string
  mfa_enrollment_due?: EnrollmentDue
  consent_required?: boolean
  consent_session?: string
  client_id?: string
  client_name?: string
  scopes?: string[]
  error_description?: string
  // Entra external authentication method (/eam/verify): the form the page
  // posts to Entra's reply address to hand back the second factor.
  form_post?: { action: string; fields: Record<string, string> }
}

// submitFormPost hands an EAM answer to Entra the way form_post wants it.
function submitFormPost(fp: { action: string; fields: Record<string, string> }) {
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = fp.action
  for (const [name, value] of Object.entries(fp.fields)) {
    const input = document.createElement('input')
    input.type = 'hidden'
    input.name = name
    input.value = value
    form.appendChild(input)
  }
  document.body.appendChild(form)
  form.submit()
}

// POST_LOGIN_PATH_KEY holds where the console goes once a sign-in that this
// page completed lands back on it, instead of /dashboard. The grace-period
// notice sets it when the user picks "Set up now". It is a path on this
// origin and nothing else: a value that is not one is ignored.
const POST_LOGIN_PATH_KEY = 'openidx_post_login_path'

function takePostLoginPath(): string | null {
  try {
    const p = sessionStorage.getItem(POST_LOGIN_PATH_KEY)
    sessionStorage.removeItem(POST_LOGIN_PATH_KEY)
    return p && p.startsWith('/') && !p.startsWith('//') ? p : null
  } catch {
    return null
  }
}

// isConsoleRedirect reports whether a completed sign-in returns to this
// console (same origin) rather than to another application, which is the
// only case where the console can take the user on to their profile.
function isConsoleRedirect(url: string): boolean {
  try {
    return new URL(url, window.location.href).origin === window.location.origin
  } catch {
    return false
  }
}

export function LoginPage() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { login, isAuthenticated, isLoading } = useAuth()
  const [error, setError] = useState('')
  const [identityProviders, setIdentityProviders] = useState<IdentityProvider[]>([])
  const [loadingIdPs, setLoadingIdPs] = useState(true)

  // Login form state
  const [loginSession, setLoginSession] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  // Home-realm discovery: the IdP an email's domain belongs to, when the
  // federation rule does not redirect on its own.
  const [suggestedIdP, setSuggestedIdP] = useState<string | null>(null)
  const discoveredFor = useRef('')
  const [password, setPassword] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  // The bot gate's challenge (global-scale plan task 1.4). challengeSiteKey is
  // non-empty only between a 403 challenge_required that carried a site key and
  // the resubmission that answers it -- the server sends one only when it can
  // also verify the answer, so a page that has one can always finish.
  const [challengeSiteKey, setChallengeSiteKey] = useState('')

  // MFA state
  const [mfaRequired, setMfaRequired] = useState(false)
  // An MFA policy refused the sign-in for want of a method the person has not
  // added; with MFA_INLINE_ENROLLMENT the server opened an enrol session and
  // the person adds one here (internal/oauth/mfa_enroll_inline.go).
  const [enrollChallenge, setEnrollChallenge] = useState<{ session: string; methods: string[] } | null>(null)
  const [mfaSession, setMfaSession] = useState('')
  // Set when Entra handed the second factor here (?eam_session=): the MFA
  // step is the same, and it completes at /eam/verify instead.
  const eamRef = useRef(false)
  const mfaVerifyPath = () => (eamRef.current ? '/eam/verify' : '/oauth/mfa-verify')
  const [mfaCode, setMfaCode] = useState('')
  const [mfaMethods, setMfaMethods] = useState<string[]>([])
  const [selectedMfaMethod, setSelectedMfaMethod] = useState<string>('')
  const [mfaMethodSelectionStep, setMfaMethodSelectionStep] = useState(false)
  const [otpSent, setOtpSent] = useState(false)
  const mfaInputRef = useRef<HTMLInputElement>(null)

  // An MFA policy's notice that a required method is due (or overdue): shown on
  // the MFA screens, and on its own screen before the redirect that completes
  // the sign-in, because a user who is not challenged sees no other screen.
  const [enrollmentDue, setEnrollmentDue] = useState<EnrollmentDue | null>(null)
  const [pendingRedirect, setPendingRedirect] = useState<{ url: string; due: EnrollmentDue } | null>(null)
  // The phone-not-seen notice, shown on the MFA screens.
  const [pushUnseen, setPushUnseen] = useState<PushUnseen | null>(null)

  // WebAuthn state
  const [webauthnLoading, setWebauthnLoading] = useState(false)

  // Push MFA state
  const [pushLoading, setPushLoading] = useState(false)
  const [, setPushChallengeId] = useState('')
  const [pushChallengeCode, setPushChallengeCode] = useState('')
  const pushPollingRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // Trust browser state. The decision is made ON the MFA screen and travels
  // with the verification (`trust_browser`), because that is the only request
  // the server can act on: it trusts the browser server-side while it still
  // holds the MFA session. A ref mirrors the checkbox so the in-flight push /
  // WebAuthn closures read the current value instead of a stale capture.
  const [trustBrowser, setTrustBrowser] = useState(false)
  const [canTrustBrowser, setCanTrustBrowser] = useState(false)
  const trustBrowserRef = useRef(false)
  const setTrustBrowserChoice = (value: boolean) => {
    trustBrowserRef.current = value
    setTrustBrowser(value)
  }

  // Consent challenge state: set when a completion path answers
  // consent_required instead of redirect_url; cleared by the decision.
  const [consentChallenge, setConsentChallenge] = useState<ConsentChallenge | null>(null)
  const [consentSubmitting, setConsentSubmitting] = useState(false)

  // Browser-session resume: /oauth/authorize appends resume=1 to this page's
  // URL when the openidx_sso cookie named a live session that it could not
  // carry straight to a code because this page has a screen to show (consent).
  const [resumeHint, setResumeHint] = useState(false)
  const [resuming, setResuming] = useState(false)
  const resumeAttempted = useRef(false)

  // Concurrent session state
  const [concurrentLimitReached, setConcurrentLimitReached] = useState(false)
  const [activeSessions, setActiveSessions] = useState<any[]>([])
  const [passwordChangeSession, setPasswordChangeSession] = useState('')
  const [pendingLoginSession, setPendingLoginSession] = useState('')

  // Passkey state
  const [passkeySupported, setPasskeySupported] = useState(false)
  const [passkeyLoading, setPasskeyLoading] = useState(false)

  // Magic link state
  const [showMagicLink, setShowMagicLink] = useState(false)
  const [magicLinkEmail, setMagicLinkEmail] = useState('')
  const [magicLinkSent, setMagicLinkSent] = useState(false)
  const [magicLinkLoading, setMagicLinkLoading] = useState(false)

  // QR login state
  const [showQRLogin, setShowQRLogin] = useState(false)
  const [qrSession, setQrSession] = useState<{ session_token: string; qr_content: string; expires_at: string } | null>(null)
  const [qrLoading, setQrLoading] = useState(false)
  const qrPollingRef2 = useRef<ReturnType<typeof setInterval> | null>(null)

  // Tenant branding state
  const [branding, setBranding] = useState<{
    logo_url?: string
    favicon_url?: string
    primary_color?: string
    secondary_color?: string
    background_color?: string
    background_image_url?: string
    login_page_title?: string
    login_page_message?: string
    portal_title?: string
    custom_css?: string
    custom_footer?: string
    powered_by_visible?: boolean
  }>({})

  // Fetch tenant branding based on domain
  useEffect(() => {
    const domain = window.location.hostname
    if (domain && domain !== 'localhost') {
      api.get<Record<string, unknown>>(`/api/v1/identity/branding?domain=${domain}`)
        .then(data => { if (data) setBranding(data as typeof branding) })
        .catch(() => {})
    }
  }, [])

  // Apply tenant branding to the document (favicon, custom CSS, page background,
  // document title). These are document-level side effects, so we apply/clean
  // them up here rather than threading them through every login sub-screen's JSX.
  useEffect(() => {
    const cleanups: Array<() => void> = []

    // Favicon
    if (branding.favicon_url) {
      let link = document.querySelector<HTMLLinkElement>("link[rel~='icon']")
      const created = !link
      if (!link) {
        link = document.createElement('link')
        link.rel = 'icon'
        document.head.appendChild(link)
      }
      const prevHref = link.href
      link.href = branding.favicon_url
      cleanups.push(() => {
        if (created) link?.remove()
        else if (link) link.href = prevHref
      })
    }

    // Document title from portal title
    if (branding.portal_title) {
      const prevTitle = document.title
      document.title = branding.portal_title
      cleanups.push(() => { document.title = prevTitle })
    }

    // Tenant-supplied custom CSS (trusted admin input, same trust level as the
    // admin Branding page). Injected as a dedicated <style> element.
    if (branding.custom_css) {
      const style = document.createElement('style')
      style.setAttribute('data-tenant-branding', 'true')
      style.textContent = branding.custom_css
      document.head.appendChild(style)
      cleanups.push(() => { style.remove() })
    }

    // Page background (color + optional image). Applied to <body> so it covers
    // every login screen variant uniformly.
    const body = document.body
    const prevBg = body.style.background
    const prevBgColor = body.style.backgroundColor
    if (branding.background_image_url) {
      body.style.background = `url("${branding.background_image_url}") center / cover no-repeat fixed`
      if (branding.background_color) body.style.backgroundColor = branding.background_color
      cleanups.push(() => { body.style.background = prevBg; body.style.backgroundColor = prevBgColor })
    } else if (branding.background_color) {
      body.style.backgroundColor = branding.background_color
      cleanups.push(() => { body.style.backgroundColor = prevBgColor })
    }

    return () => { cleanups.forEach(fn => fn()) }
  }, [branding.favicon_url, branding.portal_title, branding.custom_css, branding.background_image_url, branding.background_color])

  // Branded header pieces shared across the login sub-screens. When the tenant
  // sets a primary (and optional secondary) color we recolor the gradient title;
  // a tenant logo replaces the default Shield badge.
  const brandTitleStyle = branding.primary_color
    ? { backgroundImage: `linear-gradient(to right, ${branding.primary_color}, ${branding.secondary_color || branding.primary_color})` }
    : undefined
  const renderBrandLogo = () =>
    branding.logo_url ? (
      <img src={branding.logo_url} alt="" className="h-16 w-auto max-w-48 object-contain mx-auto" />
    ) : (
      <div className="h-16 w-16 rounded-full bg-linear-to-br from-blue-600 to-indigo-700 flex items-center justify-center shadow-lg">
        <Shield className="h-9 w-9 text-white" />
      </div>
    )

  // Check if passkeys/WebAuthn are supported
  useEffect(() => {
    if (window.PublicKeyCredential) {
      setPasskeySupported(true)
    }
  }, [])

  // Check for login_session parameter on mount.
  //
  // login_session ties this login to a pending OIDC /oauth/authorize request
  // (SecureTask and other external clients). It MUST survive:
  //   - the URL being cleaned (replaceState below),
  //   - a component remount,
  //   - the user pressing Back/Cancel from the MFA screen.
  // Keeping it only in React state (and wiping the URL) lost it on any of those,
  // so the next login submitted login_session:null and the pending OAuth request
  // silently degraded into a normal console login -> /dashboard, with no code
  // ever returned to the client. Persist it in sessionStorage as the source of
  // truth for the lifetime of the pending authorization.
  useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search)
    const fromUrl = urlParams.get('login_session')
    const session = fromUrl || sessionStorage.getItem('oidc_login_session')
    if (session) {
      sessionStorage.setItem('oidc_login_session', session)
      setLoginSession(session)
    }
    // The hint is read only from the URL: it belongs to this redirect, not
    // to the stored login_session a later visit may still carry.
    if (fromUrl && urlParams.get('resume') === '1') {
      setResumeHint(true)
    }
    // A sign-in link (GET /oauth/magic-link-verify) comes back here when it
    // cannot finish the sign-in, and says why in ?error=.
    const linkError = linkErrors[urlParams.get('error') ?? '']
    if (linkError) {
      setError(t(linkError))
    }
    // A sign-in through an identity provider whose user needs a second factor
    // comes back with the MFA session the password step would have opened,
    // and the methods it offers; the step goes on from here.
    const handedEam = urlParams.get('eam_session')
    eamRef.current = !!handedEam
    const handedMfa = urlParams.get('mfa_session') || handedEam
    if (handedMfa) {
      const methods = knownMfaMethods(urlParams.get('mfa_methods') ?? '')
      setMfaRequired(true)
      setMfaSession(handedMfa)
      setMfaCode('')
      setMfaMethods(methods.length ? methods : ['totp'])
      setCanTrustBrowser(urlParams.get('can_trust_browser') === '1')
      setTrustBrowserChoice(false)
      if (methods.length > 1 || (methods.length === 1 && methods[0] !== 'totp')) {
        setMfaMethodSelectionStep(true)
      } else {
        setSelectedMfaMethod('totp')
      }
    }
    // The same refusal through an identity provider comes back with the enrol
    // session instead of the MFA one.
    const handedEnroll = urlParams.get('enroll_session')
    if (handedEnroll) {
      const methods = (urlParams.get('methods') ?? '').split(',').filter((m) => m === 'totp' || m === 'webauthn')
      setEnrollChallenge({ session: handedEnroll, methods: methods.length ? methods : ['totp'] })
    }
    if (fromUrl || linkError || handedMfa || handedEnroll) {
      // Clear the URL parameters without reloading (the session now lives in storage).
      window.history.replaceState({}, '', '/login')
    }
    // t is stable for a language; a switch re-runs this on a URL already
    // cleared, which only re-reads the stored login_session.
  }, [t])

  // If already authenticated, redirect to dashboard — UNLESS there is a pending
  // OIDC authorization (login_session). The server's /oauth/authorize always
  // routes through this login page to mint the authorization code (there is no
  // cookie-based SSO short-circuit server-side), so an already-logged-in console
  // user must still complete the pending request here instead of being bounced
  // to /dashboard, which would strand every external client login.
  useEffect(() => {
    const pendingOIDC = loginSession || sessionStorage.getItem('oidc_login_session')
    if (isAuthenticated && !pendingOIDC) {
      navigate(takePostLoginPath() ?? '/dashboard', { replace: true })
    }
  }, [isAuthenticated, navigate, loginSession])

  // Fetch Identity Providers
  useEffect(() => {
    const fetchIdPs = async () => {
      try {
        setLoadingIdPs(true)
        const data = await api.getIdentityProviders()
        setIdentityProviders(data.filter(idp => idp.enabled)) // Only show enabled IdPs
      } catch (err) {
        // Silent failure - IdPs are optional
        console.error("Failed to fetch identity providers:", err);
      } finally {
        setLoadingIdPs(false)
      }
    }
    fetchIdPs()
  }, [])

  // Check for OAuth callback parameters and handle authentication
  useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search)
    const hasOAuthParams = urlParams.has('code') || urlParams.has('state') || urlParams.has('session_state')

    if (hasOAuthParams && !isLoading) {
      // OAuth callback - the auth provider will handle this
      const timer = setTimeout(() => {
        if (!isAuthenticated) {
          setError(t('login.errors.authFailed'))
        }
      }, 3000)

      return () => clearTimeout(timer)
    }
  }, [isAuthenticated, isLoading])

  const handleLogin = async () => {
    setError('')
    login()
  }

  // completeOIDCRedirect finalizes a pending OIDC authorization: the pending
  // login_session has now been exchanged for an authorization code embedded in
  // `url`, so clear the durable session marker and hand off to the client's
  // redirect_uri. Use this everywhere a redirect_url is returned so we never
  // leave a stale login_session behind to interfere with the next login.
  const completeOIDCRedirect = useCallback((url: string) => {
    try {
      sessionStorage.removeItem('oidc_login_session')
    } catch {
      // sessionStorage may be unavailable (private mode); non-fatal.
    }
    window.location.href = url
  }, [])

  // finishAuth is the one place a successful completion response is acted on.
  // Every path that ends an authentication (password, MFA verify, WebAuthn,
  // push, passkey, QR poll, force-login) gets one of two answers from the
  // server: a redirect_url to follow, or a consent challenge to render first.
  // Until this helper existed each path checked only redirect_url, so the
  // consent_required answer the server sends for an application with
  // require_consent left this page silent: no error, no redirect, no screen,
  // and nothing anywhere posted to /oauth/consent. Returns true when the
  // response was handled.
  const finishAuth = useCallback((data: AuthResult): boolean => {
    // Everything is proven, but the password is one somebody else chose.
    if (data.password_change_required && data.password_change_session) {
      setMfaRequired(false)
      setEnrollChallenge(null)
      setPasswordChangeSession(data.password_change_session)
      return true
    }
    // The sign-in is complete but the person is signed in in too many places:
    // they choose one to end, whichever way they signed in.
    if (data.concurrent_limit_reached && data.login_session) {
      setMfaRequired(false)
      setEnrollChallenge(null)
      setActiveSessions(data.active_sessions || [])
      setPendingLoginSession(data.login_session)
      setConcurrentLimitReached(true)
      return true
    }
    if (data.form_post) {
      submitFormPost(data.form_post)
      return true
    }
    if (data.consent_required && data.consent_session) {
      setConsentChallenge({
        consent_session: data.consent_session,
        client_id: data.client_id || '',
        client_name: data.client_name || data.client_id || '',
        scopes: Array.isArray(data.scopes) ? data.scopes : [],
      })
      return true
    }
    if (data.redirect_url) {
      if (data.mfa_enrollment_due) {
        setPendingRedirect({ url: data.redirect_url, due: data.mfa_enrollment_due })
        return true
      }
      completeOIDCRedirect(data.redirect_url)
      return true
    }
    return false
  }, [completeOIDCRedirect])

  useEffect(() => {
    // A sign-in that came back by redirect and met the session limit.
    const handedLimit = new URLSearchParams(window.location.search).get('session_limit')
    if (handedLimit) {
      window.history.replaceState({}, '', '/login')
      signInGet(`/oauth/session-limit?login_session=${encodeURIComponent(handedLimit)}`)
        .then(async (resp) => {
          const data = await resp.json()
          if (!resp.ok || !finishAuth(data)) {
            setError(data.error_description || t('login.errors.loginFailed'))
          }
        })
        .catch(() => setError(t('login.errors.network')))
    }
  }, [finishAuth, t])

  // Resume from the browser session. With the hint present, the page asks the
  // server to complete the pending request from the session the cookie names:
  // the answer is the consent challenge or the redirect, exactly as after a
  // credential login, and the person never retypes a password they typed
  // minutes ago for another application. Anything else — 401 login_required
  // (prompt=login, max_age exceeded, no usable session), a network failure —
  // leaves the form exactly as it is: the server re-verifies everything and
  // the hint is only a hint. One attempt per page load.
  useEffect(() => {
    if (!resumeHint || !loginSession || resumeAttempted.current) return
    resumeAttempted.current = true
    setResuming(true)
    ;(async () => {
      try {
        const response = await signInPost('/oauth/login/resume', { login_session: loginSession })
        const data = await response.json()
        if (response.ok) {
          finishAuth(data)
        }
      } catch {
        // The form below is the fallback for every failure.
      } finally {
        setResuming(false)
      }
    })()
  }, [resumeHint, loginSession, finishAuth])

  // submitConsent posts the user's decision. The stash behind consent_session
  // is one-time use server-side, so a refusal cannot be retried from here:
  // the challenge is dropped and the person starts over from the login form.
  const submitConsent = async (approve: boolean) => {
    if (!consentChallenge) return
    setError('')
    setConsentSubmitting(true)
    try {
      const response = await signInPost('/oauth/consent', {
        consent_session: consentChallenge.consent_session,
        approve,
      })
      const data = await response.json()
      if (!response.ok || !finishAuth(data)) {
        setConsentChallenge(null)
        setError(data.error_description || t('login.errors.consentFailed'))
      }
    } catch {
      setError(t('login.errors.network'))
    } finally {
      setConsentSubmitting(false)
    }
  }

  const handleSSOLogin = async (idp: Pick<IdentityProvider, 'id'>, loginHint?: string) => {
    setError('')
    // A pending request from another client (login_session) is completed as
    // that client's: the server takes client_id, redirect_uri, state and PKCE
    // from the stored request, so the page sends only the IdP and the handle.
    if (loginSession) {
      const authUrl = new URL(`${baseURL}/oauth/authorize`)
      authUrl.searchParams.set('idp_hint', idp.id)
      authUrl.searchParams.set('login_session', loginSession)
      if (loginHint) authUrl.searchParams.set('login_hint', loginHint)
      window.location.href = authUrl.toString()
      return
    }
    // PKCE, the same as the primary login button in lib/auth.tsx. This URL was
    // hand-built without a challenge, and the server accepted it because
    // /oauth/authorize enforced no part of RFC 7636 — so the code this flow
    // came back with had nothing to verify and the exchange below passed an
    // empty code_verifier. admin-console is a public client; the server now
    // requires a challenge from it on every path, this one included.
    //
    // The verifier goes to the same sessionStorage key the callback in
    // lib/auth.tsx reads when it exchanges the code, which is what makes the
    // round trip complete rather than merely start.
    const codeVerifier = generateCodeVerifier()
    const { challenge, method } = await generateCodeChallenge(codeVerifier)
    sessionStorage.setItem('pkce_code_verifier', codeVerifier)

    const authUrl = new URL(`${baseURL}/oauth/authorize`)
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('client_id', 'admin-console')
    authUrl.searchParams.set('redirect_uri', window.location.origin + '/login')
    authUrl.searchParams.set('scope', 'openid profile email')
    authUrl.searchParams.set('code_challenge', challenge)
    authUrl.searchParams.set('code_challenge_method', method)
    authUrl.searchParams.set('idp_hint', idp.id)
    if (loginHint) authUrl.searchParams.set('login_hint', loginHint)
    window.location.href = authUrl.toString()
  }

  // handleEmailBlur asks which IdP an email's domain signs in with
  // (POST /api/v1/identity/federation/discover). A rule with auto_redirect
  // goes there with the email as login_hint; otherwise the IdP's button is
  // highlighted. Silent on any failure: discovery is a convenience.
  const handleEmailBlur = async () => {
    const email = username.trim()
    if (!email.includes('@') || discoveredFor.current === email) return
    discoveredFor.current = email
    try {
      const response = await signInPost('/api/v1/identity/federation/discover', { email })
      if (!response.ok) return
      const data = await response.json()
      if (!data?.found || !data.provider_id) {
        setSuggestedIdP(null)
        return
      }
      if (data.auto_redirect) {
        await handleSSOLogin({ id: data.provider_id }, email)
        return
      }
      setSuggestedIdP(data.provider_id)
    } catch {
      // discovery is optional
    }
  }

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    await submitCredentials()
  }

  // restartExpiredSignIn answers a login_session the server no longer holds.
  // The id lives in sessionStorage, so leaving it there made every reload
  // resubmit the same dead id and fail the same way. A pkce_code_verifier in
  // this tab means the console itself started the sign-in, and a fresh
  // /oauth/authorize is all it needs. Any other client (the mobile app, an
  // SSO application) owns its own authorize request, which this page cannot
  // rebuild, so it is told to start again from there.
  const restartExpiredSignIn = () => {
    let consoleSignIn = false
    try {
      sessionStorage.removeItem('oidc_login_session')
      consoleSignIn = sessionStorage.getItem('pkce_code_verifier') !== null
    } catch {
      // sessionStorage may be unavailable (private mode); non-fatal.
    }
    setLoginSession(null)
    if (consoleSignIn) {
      login()
      return
    }
    setError(t('login.errors.sessionExpired'))
  }

  // submitCredentials is the credentials POST, with or without a solved
  // challenge. The challenge path re-sends the SAME credentials the person
  // already typed rather than asking them to type them again: the gate refused
  // the attempt before the password was checked, so nothing about it was
  // wrong yet, and making them retype it would be a second punishment for the
  // failures of whoever else was guessing their account name.
  const submitCredentials = async (challengeToken?: string) => {
    setError('')
    setIsSubmitting(true)

    try {
      const response = await signInPost('/oauth/login', {
        username,
        password,
        login_session: loginSession,
        ...(challengeToken ? { challenge_token: challengeToken } : {}),
      })

      const data = await response.json()

      if (!response.ok) {
        if (data.error === 'login_session_expired') {
          restartExpiredSignIn()
          return
        }
        // A refusal carrying a site key is the one failure the person can do
        // something about. Without a key the server is telling us it cannot
        // check an answer either, so the message says to wait and no widget
        // appears -- rendering one that can never be accepted would be worse
        // than the sentence alone.
        setChallengeSiteKey(
          data.error === 'challenge_required' && typeof data.site_key === 'string' ? data.site_key : '',
        )
        setError(data.error_description || t('login.errors.loginFailed'))
        return
      }
      setChallengeSiteKey('')

      if (beginSecondFactor(data)) return

      // Redirect to the URL with the authorization code
      finishAuth(data)
    } catch (err) {
      setError(t('login.errors.network'))
      console.error('Login error:', err)
    } finally {
      setIsSubmitting(false)
    }
  }

  // beginSecondFactor shows the step a first factor (password, passkey, QR) is
  // answered with when the sign-in needs more: adding a required method, or a
  // second factor. Returns true when the response was one of the two.
  const beginSecondFactor = (data: SecondFactorAnswer): boolean => {
    if (data.enroll_session) {
      setEnrollChallenge({
        session: data.enroll_session,
        methods: Array.isArray(data.methods) && data.methods.length ? data.methods : ['totp'],
      })
      return true
    }

    // Check if MFA is required
    const session = data.mfa_session
    if (data.mfa_required && session) {
      setMfaRequired(true)
      setMfaSession(session)
      setMfaCode('')
      setError('')
      setEnrollmentDue(data.mfa_enrollment_due ?? null)
      setPushUnseen(data.mfa_push_unseen ?? null)
      // Offer "trust this browser" only when the server says this browser
      // isn't trusted yet; the choice is sent with the verification below.
      setCanTrustBrowser(!!data.can_trust_browser)
      setTrustBrowserChoice(false)

      // Check if multiple MFA methods are available
      const methods = data.mfa_methods || ['totp']
      setMfaMethods(methods)

      if (methods.length > 1) {
        // Show method selection
        setMfaMethodSelectionStep(true)
      } else {
        // Single method - proceed directly
        setSelectedMfaMethod(methods[0])
        if (methods[0] === 'sms' || methods[0] === 'email') {
          sendOTP(session, methods[0])
        } else if (methods[0] === 'webauthn') {
          beginWebAuthnChallenge(session)
        } else if (methods[0] === 'push') {
          beginPushChallenge(session)
        } else {
          setTimeout(() => mfaInputRef.current?.focus(), 100)
        }
      }
      return true
    }
    return false
  }

  // Send OTP for SMS/Email methods
  const sendOTP = async (session: string, method: string) => {
    try {
      const response = await signInPost('/oauth/mfa-send-otp', {
        mfa_session: session,
        method: method,
      })

      if (response.ok) {
        setOtpSent(true)
        setTimeout(() => mfaInputRef.current?.focus(), 100)
      } else {
        const data = await response.json()
        setError(data.error_description || t('login.errors.otpSendFailed'))
      }
    } catch (err) {
      setError(t('login.errors.otpSendNetwork'))
    }
  }

  // Begin WebAuthn authentication ceremony
  const beginWebAuthnChallenge = useCallback(async (session: string) => {
    setWebauthnLoading(true)
    setError('')

    try {
      // Step 1: Get WebAuthn options from server
      const response = await signInPost('/oauth/mfa-webauthn-begin', { mfa_session: session })

      if (!response.ok) {
        const data = await response.json()
        throw new Error(data.error_description || t('login.errors.webauthnStart'))
      }

      const serverOptions = await response.json()

      // Step 2: Decode options and call browser WebAuthn API
      const publicKeyOptions = serverOptions.publicKey || serverOptions
      const options = decodeCredentialRequestOptions(publicKeyOptions as PublicKeyCredentialRequestOptionsJSON)
      const credential = await navigator.credentials.get({ publicKey: options }) as PublicKeyCredential

      if (!credential) {
        throw new Error(t('login.errors.webauthnCancelled'))
      }

      // Step 3: Serialize and send to mfa-verify
      const assertionJSON = serializeAssertionResponse(credential)

      const verifyResponse = await signInPost(mfaVerifyPath(), {
        mfa_session: session,
        code: assertionJSON,
        method: 'webauthn',
        trust_browser: trustBrowserRef.current,
      })

      const verifyData = await verifyResponse.json()

      if (!verifyResponse.ok) {
        throw new Error(verifyData.error_description || t('login.errors.webauthnVerify'))
      }

      finishAuth(verifyData)
    } catch (err) {
      const message = err instanceof Error ? err.message : t('login.errors.webauthnFailed')
      setError(message)
      setWebauthnLoading(false)
    }
  }, [])

  // Begin Push MFA challenge with polling
  const beginPushChallenge = useCallback(async (session: string) => {
    setPushLoading(true)
    setError('')

    try {
      // Step 1: Create push challenge
      const response = await signInPost('/oauth/mfa-push-begin', { mfa_session: session })

      if (!response.ok) {
        const data = await response.json()
        throw new Error(data.error_description || t('login.errors.pushStart'))
      }

      const data = await response.json()
      setPushChallengeId(data.challenge_id)
      setPushChallengeCode(data.challenge_code)

      // Step 2: Start polling for approval
      const pollInterval = setInterval(async () => {
        try {
          const statusResponse = await signInGet(`/oauth/mfa-push-status/${data.challenge_id}`)
          const statusData = await statusResponse.json()

          if (statusData.status === 'approved') {
            clearInterval(pollInterval)
            pushPollingRef.current = null

            // Step 3: Complete MFA verify with challenge_id
            const verifyResponse = await signInPost(mfaVerifyPath(), {
              mfa_session: session,
              code: data.challenge_id,
              method: 'push',
              trust_browser: trustBrowserRef.current,
            })

            const verifyData = await verifyResponse.json()

            if (!verifyResponse.ok) {
              setError(verifyData.error_description || t('login.errors.pushVerify'))
              setPushLoading(false)
              return
            }

            // A phone sign-in is one factor: the answer may ask for another.
            setPushLoading(false)
            if (beginSecondFactor(verifyData)) return
            finishAuth(verifyData)
          } else if (statusData.status === 'denied') {
            clearInterval(pollInterval)
            pushPollingRef.current = null
            setError(t('login.errors.pushDenied'))
            setPushLoading(false)
          } else if (statusData.status === 'expired') {
            clearInterval(pollInterval)
            pushPollingRef.current = null
            setError(t('login.errors.pushExpired'))
            setPushLoading(false)
          }
        } catch {
          // Network error during polling — continue polling
        }
      }, 2000)

      pushPollingRef.current = pollInterval
    } catch (err) {
      const message = err instanceof Error ? err.message : t('login.errors.pushInit')
      setError(message)
      setPushLoading(false)
    }
  }, [])

  // Cleanup push polling and QR polling on unmount
  useEffect(() => {
    return () => {
      if (pushPollingRef.current) {
        clearInterval(pushPollingRef.current)
      }
      if (qrPollingRef2.current) {
        clearInterval(qrPollingRef2.current)
      }
    }
  }, [])

  // Select MFA method when multiple are available
  const selectMfaMethod = (method: string) => {
    setSelectedMfaMethod(method)
    setMfaMethodSelectionStep(false)
    setMfaCode('')

    // Stop any existing push polling
    if (pushPollingRef.current) {
      clearInterval(pushPollingRef.current)
      pushPollingRef.current = null
    }
    setPushLoading(false)
    setWebauthnLoading(false)

    if (method === 'sms' || method === 'email') {
      sendOTP(mfaSession, method)
    } else if (method === 'webauthn') {
      beginWebAuthnChallenge(mfaSession)
    } else if (method === 'push') {
      beginPushChallenge(mfaSession)
    } else {
      setTimeout(() => mfaInputRef.current?.focus(), 100)
    }
  }

  const handleMFASubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setIsSubmitting(true)

    try {
      const response = await signInPost(mfaVerifyPath(), {
        mfa_session: mfaSession,
        code: mfaCode,
        method: selectedMfaMethod || 'totp',
        trust_browser: trustBrowserRef.current,
      })

      const data = await response.json()

      if (!response.ok) {
        setError(data.error_description || t('login.errors.invalidCode'))
        setMfaCode('')
        mfaInputRef.current?.focus()
        return
      }

      finishAuth(data)
    } catch (err) {
      setError(t('login.errors.network'))
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleBackToOptions = () => {
    // Clean up push polling
    if (pushPollingRef.current) {
      clearInterval(pushPollingRef.current)
      pushPollingRef.current = null
    }

    // NOTE: intentionally do NOT clear loginSession here. "Back to login" /
    // "Cancel" returns the user to the credentials form for the SAME pending
    // OIDC request; wiping login_session made the next submit degrade into a
    // plain console login and stranded the external client.
    setMfaRequired(false)
    setMfaSession('')
    setMfaCode('')
    setMfaMethods([])
    setSelectedMfaMethod('')
    setMfaMethodSelectionStep(false)
    setOtpSent(false)
    setWebauthnLoading(false)
    setPushLoading(false)
    setPushChallengeId('')
    setPushChallengeCode('')
    setUsername('')
    setPassword('')
    setError('')
    setTrustBrowserChoice(false)
    setCanTrustBrowser(false)
    setEnrollmentDue(null)
    setPushUnseen(null)
  }

  const handleForceLogin = async (terminateSessionId: string) => {
    try {
      const response = await signInPost('/oauth/force-login', {
        terminate_session_id: terminateSessionId,
        login_session: pendingLoginSession,
      })
      const data = await response.json()
      setConcurrentLimitReached(false)
      if (!finishAuth(data)) {
        setError(data.error_description || t('login.errors.forceLogin'))
      }
    } catch (err) {
      setConcurrentLimitReached(false)
      setError(t('login.errors.forceLogin'))
    }
  }

  const getMfaMethodInfo = (method: string): MFAOption => {
    switch (method) {
      case 'totp':
        return { method: 'totp', label: t('login.mfa.totp.label'), icon: <Smartphone className="h-5 w-5" /> }
      case 'sms':
        return { method: 'sms', label: t('login.mfa.sms.label'), icon: <Phone className="h-5 w-5" /> }
      case 'email':
        return { method: 'email', label: t('login.mfa.email.label'), icon: <Mail className="h-5 w-5" /> }
      case 'webauthn':
        return { method: 'webauthn', label: t('login.mfa.webauthn.label'), icon: <KeyRound className="h-5 w-5" /> }
      case 'push':
        return { method: 'push', label: t('login.mfa.push.label'), icon: <Bell className="h-5 w-5" /> }
      case 'backup':
        return { method: 'backup', label: t('login.mfa.backup.label'), icon: <KeyRound className="h-5 w-5" /> }
      case 'bypass':
        return { method: 'bypass', label: t('login.mfa.bypass.label'), icon: <Shield className="h-5 w-5" /> }
      default:
        return { method, label: method.toUpperCase(), icon: <Shield className="h-5 w-5" /> }
    }
  }

  const enrollmentNotice = (due: EnrollmentDue): string => {
    const methods = due.methods.map((m) => getMfaMethodInfo(m).label).join(', ')
    if (due.overdue) return t('login.enrollmentDue.overdue', { methods })
    const deadline = new Date(due.deadline)
    return t('login.enrollmentDue.due', {
      methods,
      deadline: Number.isNaN(deadline.getTime())
        ? due.deadline
        : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(deadline),
    })
  }

  const pushUnseenNotice = (notice: PushUnseen): string => {
    const fallbacks = notice.fallbacks.map((m) => getMfaMethodInfo(m).label).join(', ')
    const seen = notice.last_seen_at ? new Date(notice.last_seen_at) : null
    let text: string
    if (notice.disabled) {
      text = t('login.pushUnseen.disabled', { days: notice.stale_days, fallbacks })
    } else if (seen && !Number.isNaN(seen.getTime())) {
      text = t('login.pushUnseen.seen', {
        when: new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(seen),
        fallbacks,
      })
    } else {
      text = t('login.pushUnseen.neverSeen', { days: notice.stale_days, fallbacks })
    }
    return `${text} ${t('login.pushUnseen.askAdmin')}`
  }

  const pushUnseenBanner = pushUnseen && (
    <div role="status" className="flex items-start gap-2 p-3 mb-4 bg-amber-50 border border-amber-200 rounded-md">
      <AlertCircle className="h-4 w-4 text-amber-700 shrink-0 mt-0.5" />
      <p className="text-sm text-amber-800">{pushUnseenNotice(pushUnseen)}</p>
    </div>
  )

  const enrollmentBanner = enrollmentDue && (
    <div role="status" className="flex items-start gap-2 p-3 mb-4 bg-amber-50 border border-amber-200 rounded-md">
      <AlertCircle className="h-4 w-4 text-amber-700 shrink-0 mt-0.5" />
      <p className="text-sm text-amber-800">{enrollmentNotice(enrollmentDue)}</p>
    </div>
  )

  const handlePasskeyLogin = async () => {
    if (!loginSession) return
    setPasskeyLoading(true)
    setError('')

    try {
      const beginResp = await signInPost('/oauth/passkey-begin', { login_session: loginSession })
      if (!beginResp.ok) {
        const d = await beginResp.json()
        throw new Error(d.error_description || t('login.errors.passkeyNone'))
      }
      const serverOptions = await beginResp.json()

      const publicKeyOptions = serverOptions.publicKey || serverOptions
      const options = decodeCredentialRequestOptions(publicKeyOptions as PublicKeyCredentialRequestOptionsJSON)
      const credential = await navigator.credentials.get({ publicKey: options }) as PublicKeyCredential
      if (!credential) throw new Error(t('login.errors.passkeyCancelled'))

      const assertionJSON = serializeAssertionResponse(credential)
      const finishResp = await signInPost('/oauth/passkey-finish', {
        login_session: loginSession,
        credential: JSON.parse(assertionJSON),
      })
      const finishData = await finishResp.json()
      if (!finishResp.ok) throw new Error(finishData.error_description || t('login.errors.passkeyVerify'))
      if (!beginSecondFactor(finishData)) finishAuth(finishData)
    } catch (err) {
      const msg = err instanceof Error ? err.message : t('login.errors.passkeyFailed')
      setError(msg)
    } finally {
      setPasskeyLoading(false)
    }
  }

  // Passwordless phone sign-in: no password — prove identity by approving a
  // push on your registered device. Requires a username and a pending OIDC
  // login_session; the server only proceeds if the user has an enabled push
  // device, then we run the existing push challenge flow.
  const handlePhoneSignIn = async () => {
    if (!loginSession) return
    if (!username.trim()) {
      setError(t('login.errors.phoneNeedsUsername'))
      return
    }
    setPushLoading(true)
    setError('')
    try {
      const resp = await signInPost('/oauth/passwordless/phone/init', { username: username.trim(), login_session: loginSession })
      const data = await resp.json()
      if (!resp.ok) {
        setError(data.error_description || t('login.errors.phoneUnavailable'))
        setPushLoading(false)
        return
      }
      // Enter the MFA (push) step and start the challenge — same flow the
      // password path uses once a push factor is selected.
      setMfaRequired(true)
      setMfaSession(data.mfa_session)
      setSelectedMfaMethod('push')
      beginPushChallenge(data.mfa_session)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('login.errors.passwordlessFailed'))
      setPushLoading(false)
    }
  }

  const handleMagicLinkRequest = async () => {
    if (!loginSession || !magicLinkEmail) return
    setMagicLinkLoading(true)
    setError('')
    try {
      await signInPost('/oauth/magic-link', { email: magicLinkEmail, login_session: loginSession })
      setMagicLinkSent(true)
    } catch {
      setError(t('login.errors.magicLinkFailed'))
    } finally {
      setMagicLinkLoading(false)
    }
  }

  const initQRLogin = async () => {
    if (!loginSession) return
    setQrLoading(true)
    setShowQRLogin(true)
    setError('')

    try {
      const resp = await signInPost('/oauth/qr-login/create', { login_session: loginSession })
      if (!resp.ok) throw new Error('Failed to create QR session')
      const data = await resp.json()
      setQrSession(data)

      // Start polling
      if (qrPollingRef2.current) clearInterval(qrPollingRef2.current)
      qrPollingRef2.current = setInterval(async () => {
        try {
          const pollResp = await signInGet(`/oauth/qr-login/poll?session_token=${data.session_token}&login_session=${loginSession}`)
          const pollData = await pollResp.json()
          if (pollData.status === 'expired') {
            if (qrPollingRef2.current) clearInterval(qrPollingRef2.current)
            setQrSession(null)
            setShowQRLogin(false)
            setError(t('login.errors.qrExpired'))
          } else if (!pollResp.ok) {
            // The approval works once, so asking again cannot help.
            if (qrPollingRef2.current) clearInterval(qrPollingRef2.current)
            setQrSession(null)
            setShowQRLogin(false)
            setError(pollData.error_description || t('login.errors.loginFailed'))
          } else if (beginSecondFactor(pollData)) {
            if (qrPollingRef2.current) clearInterval(qrPollingRef2.current)
            setQrSession(null)
            setShowQRLogin(false)
          } else if (finishAuth(pollData)) {
            if (qrPollingRef2.current) clearInterval(qrPollingRef2.current)
          }
        } catch { /* ignore polling errors */ }
      }, 2000)
    } catch {
      setError(t('login.errors.qrCreateFailed'))
      setShowQRLogin(false)
    } finally {
      setQrLoading(false)
    }
  }

  if (passwordChangeSession) {
    return (
      <PasswordChangeStep
        session={passwordChangeSession}
        currentPassword={password}
        onDone={(result) => {
          setPasswordChangeSession('')
          setPassword('')
          if (!finishAuth(result)) {
            setError(result.error_description || t('login.errors.loginFailed'))
          }
        }}
      />
    )
  }

  // Choose a session to end. A screen of its own: as part of the last form below
  // it was never drawn while a sign-in was under way.
  if (concurrentLimitReached) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle className="text-lg">{t('login.concurrent.title')}</CardTitle>
            <CardDescription>
              {t('login.concurrent.description')}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {activeSessions.map((session: any) => (
              <div key={session.id} className="flex items-center justify-between rounded-lg border p-3">
                <div className="text-sm">
                  <div className="font-medium">{session.ip_address}</div>
                  <div className="text-muted-foreground truncate max-w-[200px]">{session.user_agent?.substring(0, 50)}</div>
                  <div className="text-muted-foreground text-xs">{t('login.concurrent.lastActive', { time: new Date(session.last_seen_at).toLocaleString() })}</div>
                </div>
                <Button variant="destructive" size="sm" onClick={() => handleForceLogin(session.id)}>
                  {t('login.concurrent.signOut')}
                </Button>
              </div>
            ))}
            <Button variant="outline" className="w-full" onClick={() => setConcurrentLimitReached(false)}>
              {t('common.cancel')}
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  // Add the method the policy requires, then finish the sign-in. This replaced
  // the dead end where the page could only say "ask an administrator".
  if (enrollChallenge) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              <div className="h-16 w-16 rounded-full bg-linear-to-br from-amber-500 to-orange-600 flex items-center justify-center shadow-lg">
                <Shield className="h-9 w-9 text-white" />
              </div>
            </div>
            <CardTitle className="text-2xl font-bold">{t('login.enroll.title')}</CardTitle>
          </CardHeader>
          <CardContent>
            <MfaInlineEnroll
              enrollSession={enrollChallenge.session}
              methods={enrollChallenge.methods}
              onDone={(result) => {
                if (!finishAuth(result)) {
                  setEnrollChallenge(null)
                  setError(result.error_description || t('login.errors.loginFailed'))
                }
              }}
            />
          </CardContent>
          <AuthCardFooter />
        </Card>
      </div>
    )
  }

  // The policy notice, before the redirect that completes the sign-in. When
  // the sign-in returns to this console, "Set up now" carries the user on to
  // the MFA section of their profile once it lands; another application's
  // redirect has nowhere here to carry them, so it gets Continue alone.
  if (pendingRedirect) {
    const toConsole = isConsoleRedirect(pendingRedirect.url)
    const continueSignIn = (setUp: boolean) => {
      if (setUp) {
        try {
          sessionStorage.setItem(POST_LOGIN_PATH_KEY, '/profile#mfa')
        } catch {
          // sessionStorage may be unavailable; the user lands on the dashboard.
        }
      }
      completeOIDCRedirect(pendingRedirect.url)
    }
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              <div className="h-16 w-16 rounded-full bg-linear-to-br from-amber-500 to-orange-600 flex items-center justify-center shadow-lg">
                <Shield className="h-9 w-9 text-white" />
              </div>
            </div>
            <CardTitle className="text-2xl font-bold">{t('login.enrollmentDue.title')}</CardTitle>
          </CardHeader>

          <CardContent className="space-y-4">
            <p className="text-sm">{enrollmentNotice(pendingRedirect.due)}</p>
            <p className="text-sm text-muted-foreground">{t('login.enrollmentDue.where')}</p>
            <div className="flex flex-col gap-2 sm:flex-row-reverse">
              {toConsole && (
                <Button type="button" className="w-full sm:flex-1" onClick={() => continueSignIn(true)}>
                  {t('login.enrollmentDue.setUpNow')}
                </Button>
              )}
              <Button
                type="button"
                variant={toConsole ? 'outline' : 'default'}
                className="w-full sm:flex-1"
                onClick={() => continueSignIn(false)}
              >
                {t('login.enrollmentDue.continue')}
              </Button>
            </div>
          </CardContent>

          <AuthCardFooter />
        </Card>
      </div>
    )
  }

  // Consent screen: rendered from the challenge, whichever path produced it.
  if (consentChallenge) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              <div className="h-16 w-16 rounded-full bg-linear-to-br from-blue-600 to-indigo-700 flex items-center justify-center shadow-lg">
                <Shield className="h-9 w-9 text-white" />
              </div>
            </div>
            <div>
              <CardTitle className="text-2xl font-bold">{t('login.consent.title')}</CardTitle>
              <CardDescription className="text-base mt-2">
                {t('login.consent.description', { client: consentChallenge.client_name })}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-50 border border-red-200 rounded-md">
                <AlertCircle className="h-4 w-4 text-red-600 shrink-0" />
                <p className="text-sm text-red-600">{error}</p>
              </div>
            )}

            <div>
              <p className="text-sm font-medium mb-2">{t('login.consent.scopesLabel')}</p>
              <ul aria-label={t('login.consent.scopesLabel')} className="space-y-2">
                {consentChallenge.scopes.map((scope) => (
                  <li key={scope} className="flex items-center gap-2 rounded-md border p-2 text-sm">
                    <Check className="h-4 w-4 text-green-600 shrink-0" />
                    <span className="font-mono">{scope}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-sm text-muted-foreground">{t('login.consent.duration')}</p>
            </div>

            <div className="flex gap-3">
              <Button
                type="button"
                variant="outline"
                className="flex-1"
                disabled={consentSubmitting}
                onClick={() => submitConsent(false)}
              >
                {t('login.consent.deny')}
              </Button>
              <Button
                type="button"
                className="flex-1"
                disabled={consentSubmitting}
                onClick={() => submitConsent(true)}
              >
                {consentSubmitting ? <Loader2 className="h-4 w-4 animate-spin" /> : t('login.consent.approve')}
              </Button>
            </div>
          </CardContent>

          <AuthCardFooter />
        </Card>
      </div>
    )
  }

  // The MFA screens need no login_session of their own: a sign-in through an
  // identity provider hands over its MFA session with no pending login_session.
  if (mfaRequired && mfaMethodSelectionStep) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              <div className="h-16 w-16 rounded-full bg-linear-to-br from-blue-600 to-indigo-700 flex items-center justify-center shadow-lg">
                <Shield className="h-9 w-9 text-white" />
              </div>
            </div>
            <div>
              <CardTitle className="text-2xl font-bold">
                {t('login.mfa.chooseTitle')}
              </CardTitle>
              <CardDescription className="text-base mt-2">
                {t('login.mfa.chooseSubtitle')}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent className="space-y-3">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-50 border border-red-200 rounded-md">
                <AlertCircle className="h-4 w-4 text-red-600 shrink-0" />
                <p className="text-sm text-red-600">{error}</p>
              </div>
            )}
            {enrollmentBanner}
            {pushUnseenBanner}

            {mfaMethods.map((method) => {
              const info = getMfaMethodInfo(method)
              return (
                <Button
                  key={method}
                  variant="outline"
                  className="w-full h-auto py-4 justify-start"
                  onClick={() => selectMfaMethod(method)}
                >
                  <div className="flex items-center gap-3">
                    <div className="p-2 bg-blue-100 rounded-lg text-primary">
                      {info.icon}
                    </div>
                    <div className="text-left">
                      <p className="font-medium">{info.label}</p>
                      <p className="text-xs text-muted-foreground">
                        {method === 'totp' && t('login.mfa.totp.hint')}
                        {method === 'sms' && t('login.mfa.sms.hint')}
                        {method === 'email' && t('login.mfa.email.hint')}
                        {method === 'webauthn' && t('login.mfa.webauthn.hint')}
                        {method === 'push' && t('login.mfa.push.hint')}
                        {method === 'backup' && t('login.mfa.backup.hint')}
                        {method === 'bypass' && t('login.mfa.bypass.hint')}
                      </p>
                    </div>
                  </div>
                </Button>
              )
            })}

            {!mfaMethods.includes('bypass') && (
              <p className="text-xs text-muted-foreground text-center" data-testid="mfa-no-usable-method">
                {t('login.mfa.noUsableMethod')}
              </p>
            )}

            <Button
              type="button"
              variant="ghost"
              className="w-full mt-4"
              onClick={handleBackToOptions}
            >
              <ArrowLeft className="mr-2 h-4 w-4" />
              {t('login.mfa.backToLogin')}
            </Button>
          </CardContent>

          <AuthCardFooter />
        </Card>
      </div>
    )
  }

  // Show MFA verification form
  if (mfaRequired) {
    const methodInfo = getMfaMethodInfo(selectedMfaMethod || 'totp')
    const isWebAuthn = selectedMfaMethod === 'webauthn'
    const isPush = selectedMfaMethod === 'push'
    // Backup codes (8 characters) and an administrator's bypass codes (16) are
    // letters and digits, not a 6-digit one-time code.
    const isRecoveryCode = selectedMfaMethod === 'backup' || selectedMfaMethod === 'bypass'

    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              <div className="h-16 w-16 rounded-full bg-linear-to-br from-blue-600 to-indigo-700 flex items-center justify-center shadow-lg">
                {methodInfo.icon ? (
                  <div className="text-white [&>svg]:h-9 [&>svg]:w-9">{methodInfo.icon}</div>
                ) : (
                  <KeyRound className="h-9 w-9 text-white" />
                )}
              </div>
            </div>
            <div>
              <CardTitle className="text-2xl font-bold">
                {methodInfo.label}
              </CardTitle>
              <CardDescription className="text-base mt-2">
                {selectedMfaMethod === 'totp' && t('login.mfa.totp.prompt')}
                {selectedMfaMethod === 'sms' && (otpSent ? t('login.mfa.sms.promptSent') : t('login.mfa.sms.promptSending'))}
                {selectedMfaMethod === 'email' && (otpSent ? t('login.mfa.email.promptSent') : t('login.mfa.email.promptSending'))}
                {isWebAuthn && t('login.mfa.webauthn.prompt')}
                {isPush && t('login.mfa.push.prompt')}
                {selectedMfaMethod === 'backup' && t('login.mfa.backup.prompt')}
                {selectedMfaMethod === 'bypass' && t('login.mfa.bypass.prompt')}
                {!selectedMfaMethod && t('login.mfa.totp.prompt')}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent>
            {error && (
              <div className="flex items-center gap-2 p-3 mb-4 bg-red-50 border border-red-200 rounded-md">
                <AlertCircle className="h-4 w-4 text-red-600 shrink-0" />
                <p className="text-sm text-red-600">{error}</p>
              </div>
            )}
            {enrollmentBanner}
            {pushUnseenBanner}

            {/* Trust this browser: sent WITH the verification below, which is
                what actually records the trust server-side (and lets adaptive
                MFA skip the challenge next time on this device). */}
            {canTrustBrowser && (
              <div className="flex items-start gap-3 mb-4 rounded-md border border-border bg-muted/50 p-3">
                <Checkbox
                  id="trust-browser"
                  checked={trustBrowser}
                  onCheckedChange={(checked) => setTrustBrowserChoice(checked === true)}
                  className="mt-0.5"
                />
                <Label htmlFor="trust-browser" className="text-sm font-normal leading-snug cursor-pointer">
                  {t('login.mfa.trustBrowser')}
                  <span className="block text-xs text-muted-foreground">
                    {t('login.mfa.trustBrowserHint')}
                  </span>
                </Label>
              </div>
            )}

            {/* WebAuthn: Waiting for security key */}
            {isWebAuthn && (
              <div className="space-y-4">
                {webauthnLoading ? (
                  <div className="text-center py-6">
                    <Loader2 className="h-10 w-10 animate-spin mx-auto text-primary mb-4" />
                    <p className="text-lg font-medium">{t('login.mfa.webauthn.waiting')}</p>
                    <p className="text-sm text-muted-foreground mt-2">
                      {t('login.mfa.webauthn.waitingHint')}
                    </p>
                  </div>
                ) : (
                  <div className="text-center py-6">
                    <KeyRound className="h-10 w-10 mx-auto text-muted-foreground mb-4" />
                    <Button
                      className="bg-linear-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                      size="lg"
                      onClick={() => beginWebAuthnChallenge(mfaSession)}
                    >
                      {t('login.mfa.webauthn.retry')}
                    </Button>
                  </div>
                )}
              </div>
            )}

            {/* Push MFA: Waiting for approval with challenge code */}
            {isPush && (
              <div className="space-y-4">
                {pushLoading ? (
                  <div className="text-center py-6">
                    <Loader2 className="h-10 w-10 animate-spin mx-auto text-green-600 mb-4" />
                    {pushChallengeCode && (
                      <div className="mb-4">
                        <p className="text-sm text-muted-foreground mb-2">{t('login.mfa.push.verifyNumber')}</p>
                        <div className="text-5xl font-bold font-mono tracking-widest text-blue-700">
                          {pushChallengeCode}
                        </div>
                      </div>
                    )}
                    <p className="text-lg font-medium">{t('login.mfa.push.waiting')}</p>
                    <p className="text-sm text-muted-foreground mt-2">
                      {t('login.mfa.push.waitingHint')}
                    </p>
                    <Button
                      variant="outline"
                      size="sm"
                      className="mt-4"
                      onClick={() => {
                        if (pushPollingRef.current) {
                          clearInterval(pushPollingRef.current)
                          pushPollingRef.current = null
                        }
                        setPushLoading(false)
                        setError(t('login.errors.pushCancelled'))
                      }}
                    >
                      {t('common.cancel')}
                    </Button>
                  </div>
                ) : (
                  <div className="text-center py-6">
                    <Bell className="h-10 w-10 mx-auto text-muted-foreground mb-4" />
                    <Button
                      className="bg-linear-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                      size="lg"
                      onClick={() => beginPushChallenge(mfaSession)}
                    >
                      {t('login.mfa.push.send')}
                    </Button>
                  </div>
                )}
              </div>
            )}

            {/* Standard code input (totp, sms, email, backup, bypass) */}
            {!isWebAuthn && !isPush && (
              <form onSubmit={handleMFASubmit} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="mfa-code">{t('login.mfa.codeLabel')}</Label>
                  <Input
                    ref={mfaInputRef}
                    id="mfa-code"
                    type="text"
                    inputMode={isRecoveryCode ? 'text' : 'numeric'}
                    pattern={isRecoveryCode ? undefined : '[0-9]*'}
                    maxLength={isRecoveryCode ? 32 : 6}
                    placeholder={isRecoveryCode ? '' : '000000'}
                    autoComplete={isRecoveryCode ? 'off' : 'one-time-code'}
                    autoCapitalize={isRecoveryCode ? 'off' : undefined}
                    autoCorrect={isRecoveryCode ? 'off' : undefined}
                    spellCheck={isRecoveryCode ? false : undefined}
                    value={mfaCode}
                    onChange={(e) =>
                      setMfaCode(isRecoveryCode ? e.target.value.trim() : e.target.value.replace(/\D/g, ''))
                    }
                    required
                    autoFocus
                    className={
                      isRecoveryCode
                        ? 'text-center text-lg tracking-wider font-mono'
                        : 'text-center text-2xl tracking-widest font-mono'
                    }
                  />
                </div>

                {(selectedMfaMethod === 'sms' || selectedMfaMethod === 'email') && (
                  <Button
                    type="button"
                    variant="link"
                    className="w-full text-sm"
                    onClick={() => sendOTP(mfaSession, selectedMfaMethod)}
                    disabled={isSubmitting}
                  >
                    {t('login.mfa.resend')}
                  </Button>
                )}

                <Button
                  type="submit"
                  className="w-full bg-linear-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                  size="lg"
                  disabled={isSubmitting || (isRecoveryCode ? mfaCode.length < 8 : mfaCode.length !== 6)}
                >
                  {isSubmitting ? (
                    <span className="flex items-center gap-2">
                      <Loader2 className="h-4 w-4 animate-spin" />
                      {t('login.mfa.verifying')}
                    </span>
                  ) : (
                    t('login.mfa.verify')
                  )}
                </Button>
              </form>
            )}

            <div className="space-y-2 mt-4">
              {!mfaMethods.includes('bypass') && (
                <p className="text-xs text-muted-foreground text-center" data-testid="mfa-no-usable-method">
                  {t('login.mfa.noUsableMethod')}
                </p>
              )}
              {mfaMethods.length > 1 && (
                <Button
                  type="button"
                  variant="outline"
                  className="w-full"
                  onClick={() => {
                    if (pushPollingRef.current) {
                      clearInterval(pushPollingRef.current)
                      pushPollingRef.current = null
                    }
                    setPushLoading(false)
                    setWebauthnLoading(false)
                    setMfaMethodSelectionStep(true)
                    setMfaCode('')
                    setOtpSent(false)
                  }}
                >
                  {t('login.mfa.differentMethod')}
                </Button>
              )}

              <Button
                type="button"
                variant="ghost"
                className="w-full"
                onClick={handleBackToOptions}
              >
                <ArrowLeft className="mr-2 h-4 w-4" />
                {t('login.mfa.backToLogin')}
              </Button>
            </div>
          </CardContent>

          <AuthCardFooter />
        </Card>

        <div className="absolute bottom-4 text-center w-full">
          <PoweredBy />
        </div>
      </div>
    )
  }

  // Show login form when login_session is present
  if (loginSession) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
        <div className="absolute top-4 right-4">
          <LanguageSwitcher />
        </div>
        <Card className="w-full max-w-md shadow-xl">
          <CardHeader className="text-center space-y-4">
            <div className="flex justify-center">
              {renderBrandLogo()}
            </div>
            <div>
              <CardTitle className="text-3xl font-bold bg-linear-to-r from-blue-600 to-indigo-600 bg-clip-text text-transparent" style={brandTitleStyle}>
                {branding.portal_title || 'OpenIDX'}
              </CardTitle>
              <CardDescription className="text-base mt-2">
                {branding.login_page_message || t('login.form.signInWithCredentials')}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent>
            {passkeySupported && (
              <div className="mb-4">
                <Button
                  variant="outline"
                  className="w-full gap-2"
                  onClick={handlePasskeyLogin}
                  disabled={passkeyLoading}
                >
                  {passkeyLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
                  {t('login.form.passkey')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  className="w-full gap-2"
                  onClick={handlePhoneSignIn}
                  disabled={pushLoading}
                >
                  {pushLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Smartphone className="h-4 w-4" />}
                  {t('login.form.phone')}
                </Button>
                <div className="relative my-4">
                  <div className="absolute inset-0 flex items-center"><span className="w-full border-t" /></div>
                  <div className="relative flex justify-center text-xs uppercase">
                    <span className="bg-background px-2 text-muted-foreground">{t('login.form.orPassword')}</span>
                  </div>
                </div>
              </div>
            )}

            <form onSubmit={handleCredentialsSubmit} className="space-y-4">
              {error && (
                <div className="flex items-center gap-2 p-3 bg-red-50 border border-red-200 rounded-md">
                  <AlertCircle className="h-4 w-4 text-red-600 shrink-0" />
                  <p className="text-sm text-red-600">{error}</p>
                </div>
              )}

              {challengeSiteKey && (
                <div className="space-y-2">
                  <p className="text-sm text-muted-foreground">{t('login.challenge.prompt')}</p>
                  <TurnstileChallenge
                    siteKey={challengeSiteKey}
                    onSolved={(token) => {
                      setChallengeSiteKey('')
                      void submitCredentials(token)
                    }}
                    onError={() => {
                      setChallengeSiteKey('')
                      setError(t('login.challenge.unavailable'))
                    }}
                  />
                </div>
              )}

              <div className="space-y-2">
                <Label htmlFor="username">{t('login.form.usernameLabel')}</Label>
                <Input
                  id="username"
                  name="username"
                  type="text"
                  placeholder={t('login.form.usernamePlaceholder')}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  onBlur={handleEmailBlur}
                  required
                  autoComplete="username"
                  autoFocus
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="password">{t('login.form.passwordLabel')}</Label>
                <Input
                  id="password"
                  name="password"
                  type="password"
                  placeholder={t('login.form.passwordPlaceholder')}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete="current-password"
                />
              </div>

              <Button
                type="submit"
                className="w-full bg-linear-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                size="lg"
                disabled={isSubmitting}
              >
                {isSubmitting ? (
                  <span className="flex items-center gap-2">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {t('login.form.signingIn')}
                  </span>
                ) : (
                  t('login.form.signIn')
                )}
              </Button>

              <div className="text-center">
                <Link to="/forgot-password" className="text-sm text-primary hover:text-blue-800">
                  {t('login.form.forgotPassword')}
                </Link>
              </div>

              <Button
                type="button"
                variant="ghost"
                className="w-full"
                onClick={handleBackToOptions}
              >
                <ArrowLeft className="mr-2 h-4 w-4" />
                {t('login.form.backToOptions')}
              </Button>
            </form>

            {/* Magic Link Option */}
            <div className="mt-4 pt-4 border-t">
              {!showMagicLink && !magicLinkSent && (
                <Button
                  type="button"
                  variant="ghost"
                  className="w-full text-sm text-muted-foreground"
                  onClick={() => setShowMagicLink(true)}
                >
                  <Mail className="mr-2 h-4 w-4" />
                  {t('login.magicLink.request')}
                </Button>
              )}
              {showMagicLink && !magicLinkSent && (
                <div className="space-y-2">
                  <Label htmlFor="magic-email">{t('login.magicLink.emailLabel')}</Label>
                  <div className="flex gap-2">
                    <Input
                      id="magic-email"
                      type="email"
                      placeholder="your@email.com"
                      value={magicLinkEmail}
                      onChange={(e) => setMagicLinkEmail(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleMagicLinkRequest()}
                    />
                    <Button onClick={handleMagicLinkRequest} disabled={magicLinkLoading || !magicLinkEmail}>
                      {magicLinkLoading ? <Loader2 className="h-4 w-4 animate-spin" /> : t('login.magicLink.send')}
                    </Button>
                  </div>
                </div>
              )}
              {magicLinkSent && (
                <div className="flex items-center gap-2 p-3 bg-green-50 border border-green-200 rounded-md">
                  <Check className="h-4 w-4 text-green-600 shrink-0" />
                  <p className="text-sm text-green-700">{t('login.magicLink.sent')}</p>
                </div>
              )}
            </div>

            {/* QR Code Login Option */}
            <div className="mt-2">
              {!showQRLogin && (
                <Button
                  type="button"
                  variant="ghost"
                  className="w-full text-sm text-muted-foreground"
                  onClick={initQRLogin}
                  disabled={qrLoading}
                >
                  <Smartphone className="mr-2 h-4 w-4" />
                  {t('login.qr.signIn')}
                </Button>
              )}
              {showQRLogin && qrSession && (
                <div className="space-y-3 text-center">
                  <p className="text-sm text-muted-foreground">{t('login.qr.scanHint')}</p>
                  <div className="flex justify-center">
                    <QRCodeSVG value={qrSession.qr_content} size={220} level="H" marginSize={4} />
                  </div>
                  <p className="text-xs text-muted-foreground">{t('login.qr.waiting')}</p>
                  <Button variant="ghost" size="sm" onClick={() => { setShowQRLogin(false); setQrSession(null); if (qrPollingRef2.current) clearInterval(qrPollingRef2.current) }}>
                    {t('common.cancel')}
                  </Button>
                </div>
              )}
            </div>
          </CardContent>

          <AuthCardFooter />
        </Card>

        <div className="absolute bottom-4 text-center w-full">
          <PoweredBy />
        </div>
      </div>
    )
  }

  // Show login options (SSO + OpenIDX button)
  return (
    <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
      <div className="absolute top-4 right-4">
        <LanguageSwitcher />
      </div>
      <Card className="w-full max-w-md shadow-xl">
        <CardHeader className="text-center space-y-4">
          <div className="flex justify-center">
            {renderBrandLogo()}
          </div>
          <div>
            <CardTitle className="text-3xl font-bold bg-linear-to-r from-blue-600 to-indigo-600 bg-clip-text text-transparent" style={brandTitleStyle}>
              {branding.portal_title || 'OpenIDX'}
            </CardTitle>
            <CardDescription className="text-base mt-2">
              {branding.login_page_message || t('login.options.platformSubtitle')}
            </CardDescription>
          </div>
        </CardHeader>

        <CardContent className="space-y-6">
          {resuming && (
            <div className="flex items-center justify-center gap-2 text-sm text-muted-foreground" role="status">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>{t('login.resume.checking')}</span>
            </div>
          )}
          {error && (
            <div className="flex items-center gap-2 p-3 bg-red-50 border border-red-200 rounded-md">
              <AlertCircle className="h-4 w-4 text-red-600 shrink-0" />
              <p className="text-sm text-red-600">{error}</p>
            </div>
          )}

          <div className="space-y-4">
            <p className="text-center text-sm text-muted-foreground">
              {t('login.options.accessHint')}
            </p>

            {loadingIdPs ? (
              <div className="flex justify-center">
                <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
              </div>
            ) : (
              <>
                {identityProviders.map((idp) => {
                  const ProviderIcon = getProviderIcon(idp.issuer_url)
                  return (
                    <Button
                      key={idp.id}
                      onClick={() => handleSSOLogin(idp, suggestedIdP === idp.id ? username.trim() : undefined)}
                      className={`w-full bg-gray-700 hover:bg-gray-800 text-white${suggestedIdP === idp.id ? ' ring-2 ring-offset-2 ring-blue-500' : ''}`}
                      data-suggested={suggestedIdP === idp.id ? 'true' : undefined}
                      size="lg"
                      disabled={isLoading}
                    >
                      {ProviderIcon ? <ProviderIcon className="mr-2 h-4 w-4" /> : <Globe className="mr-2 h-4 w-4" />}
                      {t('login.options.ssoWith', { name: idp.name })}
                    </Button>
                  )
                })}

                {identityProviders.length > 0 && <div className="relative my-4">
                  <div className="absolute inset-0 flex items-center">
                    <span className="w-full border-t" />
                  </div>
                  <div className="relative flex justify-center text-xs uppercase">
                    <span className="bg-card px-2 text-muted-foreground">{t('login.options.orContinueWith')}</span>
                  </div>
                </div>}

                <Button
                  onClick={handleLogin}
                  className="w-full bg-linear-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                  size="lg"
                  disabled={isLoading}
                >
                  {isLoading ? (
                    <span className="flex items-center gap-2">
                      <Loader2 className="h-4 w-4 animate-spin" />
                      {t('login.form.signingIn')}
                    </span>
                  ) : (
                    t('login.options.signInOpenidx')
                  )}
                </Button>

                <div className="text-center">
                  <Link to="/forgot-password" className="text-sm text-primary hover:text-blue-800">
                    {t('login.form.forgotPassword')}
                  </Link>
                </div>
              </>
            )}
          </div>

          <div className="text-center">
            <p className="text-xs text-muted-foreground">
              {t('login.options.securedBy')}
            </p>
          </div>
        </CardContent>

        <AuthCardFooter />
      </Card>

      {/* Footer branding */}
      <div className="absolute bottom-4 text-center w-full space-y-1">
        {branding.custom_footer && (
          <p className="text-sm text-muted-foreground">{branding.custom_footer}</p>
        )}
        {branding.powered_by_visible !== false && (
          <PoweredBy />
        )}
      </div>
    </div>
  )
}
