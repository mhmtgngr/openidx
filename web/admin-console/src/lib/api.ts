import axios, { AxiosError, AxiosRequestConfig } from 'axios'
import { getAccessToken, renewIfDue } from './access-token'
import type { FactorProof } from './factor-proof'
import { tokenIsPlatformAdmin } from './platform-admin'
import { askForStepUp, isStepUpRefusal, type StepUpConfig } from './step-up'

// Registerable session-expiry hook. The auth context registers a handler; the
// 401 interceptor calls notifyAuthExpired so a dead session surfaces ONE re-login
// dialog instead of scattered masked-empty states. Exempts the auth endpoints to
// avoid redirect loops.
let authExpiredHandler: (() => void) | null = null
export function setAuthExpiredHandler(fn: (() => void) | null) {
  authExpiredHandler = fn
}
export function notifyAuthExpired(url: string | undefined) {
  const u = url || ''
  const exempt = u.includes('/oauth/') || u.endsWith('/login')
  if (!exempt && authExpiredHandler) authExpiredHandler()
}

export interface UserProfile {
  id: string
  username: string
  email: string
  firstName: string
  lastName: string
  enabled: boolean
  emailVerified: boolean
  createdAt: string
  mfaEnabled: boolean
  mfaMethods: string[]
}

export interface MFASetupResponse {
  secret: string
  qrCodeUrl: string
}

export interface MFAEnableResponse {
  status: string
  backupCodes: string[]
}

export interface IdentityProvider {
  id: string;
  name: string;
  provider_type: 'oidc' | 'saml';
  issuer_url: string;
  client_id: string;
  client_secret: string;
  scopes: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
  // Federation profile (internal/identity/federation_profile.go).
  discovery_url?: string;
  use_pkce?: boolean;
  trust_upstream_mfa?: boolean;
  claims_mapping?: Record<string, string>;
  group_mapping?: { claim_value: string; group_id: string }[];
  jit_policy?: IdentityProviderJITPolicy;
  pass_through_params?: string[];
  external_id_claim?: string;
}

export interface IdentityProviderJITPolicy {
  provision: boolean;
  population: string;
  link_by_email?: boolean;
  vendor_org_id?: string;
  population_rules?: { claim: string; values: string[]; population: string }[];
}

export interface RuleCondition {
  field: string
  operator: string
  value: string
}

export interface RuleAction {
  type: string
  target: string
  parameters?: Record<string, unknown>
}

export interface ProvisioningRule {
  id: string
  name: string
  description: string
  trigger: string
  conditions: RuleCondition[]
  actions: RuleAction[]
  enabled: boolean
  priority: number
  created_at: string
  updated_at: string
}

export interface VaultSecretMeta {
  id: string
  name: string
  type: string
  description?: string
  current_version: number
  created_at: string
  updated_at: string
}

export interface VaultVersion {
  version: number
  key_id: number
  created_by?: string
  created_at: string
}

export interface VaultSecretDetail extends VaultSecretMeta {
  versions: VaultVersion[]
}

export interface VaultGrant {
  id: string
  secret_id: string
  principal_type: string
  principal_id: string
  actions: string[]
  expires_at?: string
  granted_by?: string
}

export interface VaultCheckout {
  id: string
  secret_version: number
  principal_id?: string
  mode: string
  reason?: string
  leased_at: string
  expires_at?: string
  status: string
}

export interface VaultGenerationPolicy {
  length: number
  upper: boolean
  lower: boolean
  digits: boolean
  symbols: boolean
}

export interface VaultRotationPolicy {
  id: string
  org_id: string
  secret_id: string
  connector_type: string
  connector_config: Record<string, unknown>
  generation_policy: VaultGenerationPolicy
  interval_seconds: number
  rotate_on_checkout: boolean
  enabled: boolean
  next_run_at?: string
  last_run_at?: string
  last_status?: string
  created_at: string
  updated_at: string
}

export interface VaultRotationPolicyInput {
  secret_id: string
  connector_type: string
  connector_config: Record<string, unknown>
  generation_policy: VaultGenerationPolicy
  interval_seconds: number
  rotate_on_checkout: boolean
  enabled: boolean | null
}

export interface VaultRotationRun {
  id: string
  status: string
  trigger: string
  connector_type: string
  version_from?: number
  version_to?: number
  error_message?: string
  started_at?: string
  completed_at?: string
}

// Get API base URL based on environment.
//
// This used to fall through to a hardcoded http://localhost:8005 -- admin-api
// -- in dev, and for any build served from http://localhost:3000. admin-api
// owns a slice of /api/v1; identity, governance, audit, provisioning and
// access own the rest, so the console sent its whole API surface to one
// service and got 404 for everything that service does not register. The
// login page's own "fetch identity providers" call was one of them. It also
// meant Vite's dev proxy was never consulted: axios had an absolute base, so
// no request was ever relative enough to proxy.
const getAPIBaseURL = (): string => {
  const envURL = import.meta.env.VITE_API_URL || import.meta.env.VITE_API_BASE_URL
  if (envURL) {
    return envURL
  }

  // Dev: relative, so Vite's proxy routes each prefix to its service. That map
  // mirrors the deployed edge router (see vite.config.ts).
  if (import.meta.env.DEV) {
    return ''
  }

  // A built bundle talks to the origin it was served from. In every documented
  // deployment the thing serving the SPA also fronts the API: nginx serves the
  // console and sends /api/v1/ to APISIX
  // (deployments/docker/nginx/site.conf.template). Set VITE_API_URL
  // when that is not true for you.
  return window.location.origin
}

export const baseURL = getAPIBaseURL()

// Get OAuth URL based on environment
// Export as function for use in auth.tsx
export function getOAuthURL(): string {
  return import.meta.env.VITE_OAUTH_URL || baseURL
}

const axiosInstance = axios.create({
  baseURL,
  headers: {
    'Content-Type': 'application/json',
  },
})

// Request interceptor to add auth token + tenant selection
axiosInstance.interceptors.request.use(async (config) => {
  await renewIfDue()
  const token = getAccessToken()
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  // Multi-tenancy: when a platform admin has selected an org, scope every
  // request to it via X-Org-Slug (the signal the backend tenant resolver
  // honors first). Anyone else's token applies in its own org, and the API
  // refuses it for another. The selector once showed to every super_admin, so
  // a selection can be left in storage for a token that is not a platform
  // admin's; sending it would turn every request into a 403.
  const orgSlug = localStorage.getItem('selected_org_slug')
  if (orgSlug && tokenIsPlatformAdmin(token) && !(config as StepUpConfig).ownOrganization) {
    config.headers['X-Org-Slug'] = orgSlug
  }
  return config
})

// Exported for auth.tsx to signal when auth init is complete (kept for potential future use)
// eslint-disable-next-line @typescript-eslint/no-unused-vars
export const setAuthInitializing = (_value: boolean) => {
  // Currently not used - 401 handling moved to auth context
}

// Response interceptor for error handling
axiosInstance.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    if (error.response?.status === 401) {
      // Log 401 errors but don't auto-redirect - let the auth context handle session state
      // This prevents redirect loops when the backend rejects tokens during auth flow
      console.warn('[API] 401 Unauthorized:', error.config?.url)
      notifyAuthExpired(error.config?.url)
    }

    // The change needs a fresh second factor: ask for it, then send the change
    // again. Declining leaves the page with the refusal.
    const refused = error.config as StepUpConfig | undefined
    if (refused && !refused._steppedUp && (await isStepUpRefusal(error)) && (await askForStepUp())) {
      refused._steppedUp = true
      return axiosInstance(refused)
    }

    // 503 temporarily_unavailable: the backend returns this (with a Retry-After
    // header) during a transient dependency brownout — e.g. a database failover
    // (see internal/oauth/unavailable.go). It is meant to be RETRIED, not shown
    // to the user as a hard failure. Retry idempotent requests a bounded number
    // of times, honoring Retry-After, so a brief DB blip stays invisible.
    const config = error.config as (AxiosRequestConfig & { _ha503Retries?: number }) | undefined
    const method = (config?.method || 'get').toLowerCase()
    const isIdempotent = method === 'get' || method === 'head' || method === 'options'
    if (error.response?.status === 503 && config && isIdempotent) {
      const attempts = config._ha503Retries ?? 0
      const MAX_503_RETRIES = 3
      if (attempts < MAX_503_RETRIES) {
        config._ha503Retries = attempts + 1
        // Honor Retry-After (seconds); default to a short capped backoff.
        const retryAfterHeader = error.response.headers?.['retry-after']
        const retryAfterSec = retryAfterHeader ? parseInt(String(retryAfterHeader), 10) : NaN
        const delayMs = Number.isFinite(retryAfterSec)
          ? Math.min(retryAfterSec * 1000, 10000)
          : Math.min(500 * 2 ** attempts, 4000)
        console.warn(`[API] 503 temporarily_unavailable on ${config.url} — retry ${config._ha503Retries}/${MAX_503_RETRIES} in ${delayMs}ms`)
        await new Promise((resolve) => setTimeout(resolve, delayMs))
        return axiosInstance(config)
      }
    }

    return Promise.reject(error)
  }
)

// Self-heal control panel types (mirror internal/selfheal + the admin-api handler).
export type SelfHealMode = 'off' | 'observe' | 'tier0' | 'tier1'

export interface SelfHealFinding {
  fingerprint: string
  class: string
  severity: string
  service: string
  message: string
  suggested_action?: string
  count?: number
  first_seen?: string
  last_seen?: string
  status?: string
}

export interface SelfHealStatus {
  mode: SelfHealMode
  kill_switch: boolean
  stale: boolean
  snapshot_ts: string
  findings: SelfHealFinding[]
}

export interface SelfHealAction {
  ts: string
  fingerprint: string
  action: string
  result: string
}

export const api = {
  get: async <T>(url: string, config?: AxiosRequestConfig): Promise<T> => {
    const response = await axiosInstance.get<T>(url, config)
    return response.data
  },

  // A file the server answers a POST with, and the headers that describe it.
  postForFile: async (url: string, data?: unknown): Promise<{ blob: Blob; headers: Record<string, string> }> => {
    const response = await axiosInstance.post<Blob>(url, data, { responseType: 'blob' })
    return { blob: response.data, headers: Object.fromEntries(Object.entries(response.headers).map(([k, v]) => [k, String(v)])) }
  },
  getWithHeaders: async <T>(url: string, config?: AxiosRequestConfig): Promise<{ data: T; headers: Record<string, string> }> => {
    const response = await axiosInstance.get<T>(url, config)
    const headers: Record<string, string> = {}
    if (response.headers) {
      Object.entries(response.headers).forEach(([key, value]) => {
        if (typeof value === 'string') headers[key] = value
      })
    }
    return { data: response.data, headers }
  },

  post: async <T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> => {
    const response = await axiosInstance.post<T>(url, data, config)
    return response.data
  },

  put: async <T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> => {
    const response = await axiosInstance.put<T>(url, data, config)
    return response.data
  },

  patch: async <T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> => {
    const response = await axiosInstance.patch<T>(url, data, config)
    return response.data
  },

  delete: async <T>(url: string, config?: AxiosRequestConfig): Promise<T> => {
    const response = await axiosInstance.delete<T>(url, config)
    return response.data
  },

  // Self-heal control panel
  selfheal: {
    status: () => api.get<SelfHealStatus>('/api/v1/selfheal/status'),
    findings: (params?: { class?: string; severity?: string; status?: string }) => {
      const q = new URLSearchParams()
      if (params?.class) q.set('class', params.class)
      if (params?.severity) q.set('severity', params.severity)
      if (params?.status) q.set('status', params.status)
      const qs = q.toString()
      return api.get<{ findings: SelfHealFinding[] }>(`/api/v1/selfheal/findings${qs ? '?' + qs : ''}`)
    },
    history: (limit = 50) => api.get<{ actions: SelfHealAction[] }>(`/api/v1/selfheal/history?limit=${limit}`),
    setMode: (mode: SelfHealMode, confirm?: string) =>
      api.put<{ mode: SelfHealMode }>('/api/v1/selfheal/mode', { mode, confirm }),
    killSwitch: (enabled: boolean) =>
      api.post<{ kill_switch: boolean }>('/api/v1/selfheal/kill-switch', { enabled }),
    sweep: () => api.post<{ output: string }>('/api/v1/selfheal/sweep', {}),
  },

  // Identity Providers API
  getIdentityProviders: async (): Promise<IdentityProvider[]> => {
    const response = await api.get<IdentityProvider[]>('/api/v1/identity/providers');
    return response;
  },

  createIdentityProvider: async (data: Omit<IdentityProvider, 'id' | 'created_at' | 'updated_at'>): Promise<IdentityProvider> => {
    const response = await api.post<IdentityProvider>('/api/v1/identity/providers', data);
    return response;
  },

  getIdentityProvider: async (id: string): Promise<IdentityProvider> => {
    const response = await api.get<IdentityProvider>(`/api/v1/identity/providers/${id}`);
    return response;
  },

  updateIdentityProvider: async (id: string, data: Partial<IdentityProvider>): Promise<IdentityProvider> => {
    const response = await api.put<IdentityProvider>(`/api/v1/identity/providers/${id}`, data);
    return response;
  },

  deleteIdentityProvider: async (id: string): Promise<void> => {
    await api.delete<void>(`/api/v1/identity/providers/${id}`);
  },

  // Provisioning Rules API
  getProvisioningRules: async (): Promise<ProvisioningRule[]> => {
    return api.get<ProvisioningRule[]>('/api/v1/provisioning/rules')
  },

  createProvisioningRule: async (data: Omit<ProvisioningRule, 'id' | 'created_at' | 'updated_at'>): Promise<ProvisioningRule> => {
    return api.post<ProvisioningRule>('/api/v1/provisioning/rules', data)
  },

  updateProvisioningRule: async (id: string, data: Partial<ProvisioningRule>): Promise<ProvisioningRule> => {
    return api.put<ProvisioningRule>(`/api/v1/provisioning/rules/${id}`, data)
  },

  deleteProvisioningRule: async (id: string): Promise<void> => {
    await api.delete<void>(`/api/v1/provisioning/rules/${id}`)
  },

  postFormData: async <T>(url: string, formData: FormData): Promise<T> => {
    const response = await axiosInstance.post<T>(url, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
    return response.data
  },

  // WebAuthn API
  getWebAuthnCredentials: async (): Promise<WebAuthnCredential[]> => {
    return api.get<WebAuthnCredential[]>('/api/v1/identity/mfa/webauthn/credentials')
  },

  beginWebAuthnRegistration: async (): Promise<unknown> => {
    return api.post<unknown>('/api/v1/identity/mfa/webauthn/register/begin')
  },

  // The changes below carry the proof a change to the account's second factors
  // needs (lib/factor-proof.ts) in the request body, when there is one.
  finishWebAuthnRegistration: async (data: unknown, proof?: FactorProof): Promise<WebAuthnCredential> => {
    return api.post<WebAuthnCredential>('/api/v1/identity/mfa/webauthn/register/finish', {
      ...(data as Record<string, unknown>),
      ...proof,
    })
  },

  deleteWebAuthnCredential: async (credentialId: string, proof?: FactorProof): Promise<void> => {
    await api.delete<void>(`/api/v1/identity/mfa/webauthn/credentials/${credentialId}`, { data: proof })
  },

  // Push MFA API
  getPushDevices: async (): Promise<PushMFADevice[]> => {
    return api.get<PushMFADevice[]>('/api/v1/identity/mfa/push/devices')
  },

  registerPushDevice: async (data: PushMFAEnrollment, proof?: FactorProof): Promise<PushMFADevice> => {
    return api.post<PushMFADevice>('/api/v1/identity/mfa/push/devices', { ...data, ...proof })
  },

  // startPushEnrollment mints a QR enrollment ticket so an authenticator app can
  // scan and bind itself as a push device (Google/MS-Authenticator style).
  startPushEnrollment: async (proof?: FactorProof): Promise<PushEnrollmentTicket> => {
    return api.post<PushEnrollmentTicket>('/api/v1/identity/mfa/push/enroll/start', proof ?? {})
  },

  deletePushDevice: async (deviceId: string, proof?: FactorProof): Promise<void> => {
    await api.delete<void>(`/api/v1/identity/mfa/push/devices/${deviceId}`, { data: proof })
  },

  vault: {
    listSecrets: () => api.get<{ secrets: VaultSecretMeta[] | null }>('/api/v1/vault/secrets'),
    createSecret: (body: { name: string; type: string; description?: string; value: string; metadata?: Record<string, unknown> }) =>
      api.post<VaultSecretMeta>('/api/v1/vault/secrets', body),
    getSecret: (id: string) => api.get<VaultSecretDetail>(`/api/v1/vault/secrets/${id}`),
    newVersion: (id: string, value: string) =>
      api.put<{ version: number }>(`/api/v1/vault/secrets/${id}/version`, { value }),
    deleteSecret: (id: string) => api.delete<void>(`/api/v1/vault/secrets/${id}`),
    reveal: (id: string, reason: string) =>
      api.post<{ value: string }>(`/api/v1/vault/secrets/${id}/reveal`, { reason }),
    addGrant: (id: string, grant: { principal_type: string; principal_id: string; actions: string[]; expires_at?: string }) =>
      api.post<{ id: string }>(`/api/v1/vault/secrets/${id}/grants`, grant),
    removeGrant: (id: string, grantId: string) =>
      api.delete<void>(`/api/v1/vault/secrets/${id}/grants/${grantId}`),
    listGrants: (id: string) =>
      api.get<{ grants: VaultGrant[] | null }>(`/api/v1/vault/secrets/${id}/grants`),
    listCheckouts: (id: string) =>
      api.get<{ checkouts: VaultCheckout[] | null }>(`/api/v1/vault/secrets/${id}/checkouts`),
    listPolicies: (secretId?: string) =>
      api.get<{ policies: VaultRotationPolicy[] | null }>(
        secretId
          ? `/api/v1/vault/rotation-policies?secret_id=${encodeURIComponent(secretId)}`
          : '/api/v1/vault/rotation-policies',
      ),
    createPolicy: (body: VaultRotationPolicyInput) =>
      api.post<VaultRotationPolicy>('/api/v1/vault/rotation-policies', body),
    getPolicy: (id: string) =>
      api.get<VaultRotationPolicy>(`/api/v1/vault/rotation-policies/${id}`),
    updatePolicy: (id: string, body: VaultRotationPolicyInput) =>
      api.put<VaultRotationPolicy>(`/api/v1/vault/rotation-policies/${id}`, body),
    deletePolicy: (id: string) =>
      api.delete<void>(`/api/v1/vault/rotation-policies/${id}`),
    rotateNow: (secretId: string) =>
      api.post<VaultRotationRun | { status: string }>(`/api/v1/vault/secrets/${secretId}/rotate`),
    listRotations: (secretId: string) =>
      api.get<{ rotations: VaultRotationRun[] | null }>(`/api/v1/vault/secrets/${secretId}/rotations`),
  },

  // PAM connection manager (Devolutions RDM parity). Sessions launch through
  // the access-service Guacamole broker with the credential injected
  // server-side; the browser only ever receives a connect URL.
  pam: {
    listEntryTypes: () =>
      api.get<{ types: PamEntryType[] }>('/api/v1/access/pam/entry-types'),
    listFolders: () =>
      api.get<{ folders: PamFolder[] }>('/api/v1/access/pam/folders'),
    createFolder: (body: { parent_id?: string; name: string; icon?: string; description?: string }) =>
      api.post<{ id: string }>('/api/v1/access/pam/folders', body),
    updateFolder: (id: string, body: { parent_id?: string; name: string; icon?: string; description?: string }) =>
      api.put<{ id: string }>(`/api/v1/access/pam/folders/${id}`, body),
    deleteFolder: (id: string) => api.delete<void>(`/api/v1/access/pam/folders/${id}`),
    listEntries: (params?: { folder_id?: string; type?: string; q?: string; favorites?: boolean }) => {
      const qs = new URLSearchParams()
      if (params?.folder_id) qs.set('folder_id', params.folder_id)
      if (params?.type) qs.set('type', params.type)
      if (params?.q) qs.set('q', params.q)
      if (params?.favorites) qs.set('favorites', 'true')
      const suffix = qs.toString() ? `?${qs.toString()}` : ''
      return api.get<{ entries: PamEntry[] }>(`/api/v1/access/pam/entries${suffix}`)
    },
    getEntry: (id: string) => api.get<PamEntry>(`/api/v1/access/pam/entries/${id}`),
    createEntry: (body: PamEntryInput) =>
      api.post<{ id: string }>('/api/v1/access/pam/entries', body),
    updateEntry: (id: string, body: PamEntryInput) =>
      api.put<{ id: string }>(`/api/v1/access/pam/entries/${id}`, body),
    deleteEntry: (id: string) => api.delete<void>(`/api/v1/access/pam/entries/${id}`),
    readRdpCertificate: (id: string) =>
      api.post<{ certificate: PamRdpCertificate }>(`/api/v1/access/pam/entries/${id}/rdp-certificate`),
    favorite: (id: string) => api.post<{ favorite: boolean }>(`/api/v1/access/pam/entries/${id}/favorite`),
    unfavorite: (id: string) => api.delete<{ favorite: boolean }>(`/api/v1/access/pam/entries/${id}/favorite`),
    connect: (id: string) => api.post<PamConnectResult>(`/api/v1/access/pam/entries/${id}/connect`),
    reveal: (id: string, reason: string) =>
      api.post<{ value: string }>(`/api/v1/access/pam/entries/${id}/reveal`, { reason }),
    requestAccess: (id: string, reason: string) =>
      api.post<{ request_id: string }>(`/api/v1/access/pam/entries/${id}/request`, { reason }),
    listGrants: (id: string) =>
      api.get<{ grants: PamEntryGrant[] }>(`/api/v1/access/pam/entries/${id}/grants`),
    addGrant: (id: string, grant: { principal_type: string; principal_id: string; actions: string[]; expires_at?: string }) =>
      api.post<{ id: string }>(`/api/v1/access/pam/entries/${id}/grants`, grant),
    removeGrant: (id: string, grantId: string) =>
      api.delete<void>(`/api/v1/access/pam/entries/${id}/grants/${grantId}`),
    listRequests: () =>
      api.get<{ requests: PamAccessRequest[] }>('/api/v1/access/pam/entry-requests'),
    approveRequest: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/entry-requests/${id}/approve`),
    denyRequest: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/entry-requests/${id}/deny`),
    // SSH command rules, and the commands they hold for approval.
    listCommandRules: () =>
      api.get<{ rules: SshCommandRule[]; enforced_on: SshCommandEnforcement }>('/api/v1/access/pam/command-rules'),
    createCommandRule: (rule: SshCommandRuleInput) =>
      api.post<SshCommandRule>('/api/v1/access/pam/command-rules', rule),
    updateCommandRule: (id: string, rule: SshCommandRuleInput) =>
      api.put<SshCommandRule>(`/api/v1/access/pam/command-rules/${id}`, rule),
    deleteCommandRule: (id: string) => api.delete<void>(`/api/v1/access/pam/command-rules/${id}`),
    testCommandRules: (body: { command: string; entry_id?: string; role?: string; group_id?: string }) =>
      api.post<SshCommandTestResult>('/api/v1/access/pam/command-rules/test', body),
    listCommandApprovals: () =>
      api.get<{ approvals: SshCommandApproval[] }>('/api/v1/access/pam/command-approvals'),
    decideCommandApproval: (id: string, decision: 'approve' | 'deny') =>
      api.post<{ status: string }>(`/api/v1/access/pam/command-approvals/${id}/${decision}`),
    listSponsoredCommandApprovals: () =>
      api.get<{ approvals: SshCommandApproval[] }>('/api/v1/access/pam/sponsored/command-approvals'),
    decideSponsoredCommandApproval: (id: string, decision: 'approve' | 'deny') =>
      api.post<{ status: string }>(`/api/v1/access/pam/sponsored/command-approvals/${id}/${decision}`),
    listSessions: () =>
      api.get<{ sessions: PamEntrySession[] }>('/api/v1/access/pam/sessions'),
    importRDM: (data: string, folderId?: string) =>
      api.post<PamImportResult>('/api/v1/access/pam/import/rdm', { data, folder_id: folderId }),
    brokerStatus: () =>
      api.get<PamBrokerStatus>('/api/v1/access/pam/broker/status'),
    enableZiti: (id: string) =>
      api.post<{ reach_mode: string; ziti_service_name?: string; ziti_intercept_port?: number }>(`/api/v1/access/pam/entries/${id}/ziti/enable`),
    disableZiti: (id: string) =>
      api.post<{ reach_mode: string }>(`/api/v1/access/pam/entries/${id}/ziti/disable`),
    // The sponsor's side (section 6.10 of the third-party access framework):
    // their external users' launch approvals, live sessions and moderation
    // requests. Each answers only for the caller's own external users, and is
    // empty for anyone who sponsors no one.
    listSponsoredRequests: () =>
      api.get<{ requests: PamAccessRequest[] }>('/api/v1/access/pam/sponsored/entry-requests'),
    approveSponsoredRequest: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/sponsored/entry-requests/${id}/approve`),
    denySponsoredRequest: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/sponsored/entry-requests/${id}/deny`),
    listSponsoredSessions: () =>
      api.get<{ sessions: SponsoredSession[] }>('/api/v1/access/pam/sponsored/sessions'),
    watchSponsoredSession: (id: string) =>
      api.post<{ share_url: string; read_only: boolean }>(`/api/v1/access/pam/sponsored/sessions/${id}/watch`),
    endSponsoredSession: (id: string) =>
      api.post<{ ended: boolean }>(`/api/v1/access/pam/sponsored/sessions/${id}/end`),
    listSponsoredModeration: () =>
      api.get<{ pending: SponsoredModerationRequest[] }>('/api/v1/access/pam/sponsored/moderation'),
    joinSponsoredModeration: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/sponsored/moderation/${id}/join`),
    // Moderation: a session on an entry that requires a moderator waits until
    // one joins. The user asks; an administrator (or the sponsor) joins.
    requestModeration: (entryId: string, reason?: string) =>
      api.post<{ id: string; status: string }>('/api/v1/access/pam/moderation/request', { entry_id: entryId, reason }),
    getModeration: (id: string) =>
      api.get<PamModerationStatus>(`/api/v1/access/pam/moderation/${id}`),
    listPendingModeration: () =>
      api.get<{ pending: PamModerationRequest[] | null }>('/api/v1/access/pam/moderation/pending'),
    joinModeration: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/moderation/${id}/join`),
    listModerating: () =>
      api.get<{ moderations: PamModeratedSession[] }>('/api/v1/access/pam/moderation/moderating'),
    watchModeration: (id: string) =>
      api.post<{ share_url: string; read_only: boolean }>(`/api/v1/access/pam/moderation/${id}/watch`),
    endModeration: (id: string) =>
      api.post<{ status: string }>(`/api/v1/access/pam/moderation/${id}/end`),
  },
  windowsApps: {
    // Apps + pools + host posture, in one call so the catalog page renders in
    // a single round trip.
    list: () =>
      api.get<{
        apps: WindowsApp[]
        pools: WindowsAppPool[]
        host_state: WindowsAppHostState[]
        host_agents: WindowsAppHostAgent[]
      }>('/api/v1/access/pam/apps'),
    // End-user launchable-apps view for the portal tiles — only apps the caller
    // is permitted to launch (RBAC-filtered server-side).
    listMine: () => api.get<{ apps: MyWindowsApp[] }>('/api/v1/access/pam/my-apps'),
    create: (body: WindowsAppInput) =>
      api.post<{ id: string }>('/api/v1/access/pam/apps', body),
    update: (id: string, body: WindowsAppInput) =>
      api.put<{ id: string }>(`/api/v1/access/pam/apps/${id}`, body),
    remove: (id: string) => api.delete<void>(`/api/v1/access/pam/apps/${id}`),
    // Launch. On a placement conflict the server replies 409 with a
    // WindowsAppLaunchConflict body; pass replaceSessionId to a retry to
    // disconnect that session and take its slot.
    launch: (id: string, replaceSessionId?: string) => {
      const qs = replaceSessionId ? `?replace=${encodeURIComponent(replaceSessionId)}` : ''
      return api.post<WindowsAppLaunchResult>(`/api/v1/access/pam/apps/${id}/launch${qs}`)
    },
    iconURL: (id: string) => `/api/v1/access/pam/apps/${id}/icon`,
    // Pools
    listPools: () => api.get<{ pools: WindowsAppPool[] }>('/api/v1/access/pam/app-pools'),
    createPool: (body: { name: string; description?: string; placement?: string }) =>
      api.post<{ id: string }>('/api/v1/access/pam/app-pools', body),
    updatePool: (id: string, body: { name: string; description?: string; placement?: string }) =>
      api.put<{ id: string }>(`/api/v1/access/pam/app-pools/${id}`, body),
    removePool: (id: string) => api.delete<void>(`/api/v1/access/pam/app-pools/${id}`),
    addPoolMember: (poolId: string, body: { host_entry_id: string; max_sessions?: number }) =>
      api.post<{ id: string }>(`/api/v1/access/pam/app-pools/${poolId}/members`, body),
    removePoolMember: (poolId: string, memberId: string) =>
      api.delete<void>(`/api/v1/access/pam/app-pools/${poolId}/members/${memberId}`),
    // Discovery import: paste the PowerShell JSON output. Distinct path
    // (not /pam/apps/import) to avoid the /pam/apps/:id route collision.
    importDiscovery: (hostEntryId: string, data: string) =>
      api.post<{ apps_created: number; apps_updated: number; host_updated: boolean }>(
        `/api/v1/access/pam/app-import`, { host_entry_id: hostEntryId, data },
      ),
    // Bind / unbind an enrolled agent to a windows_app_host so its discovery
    // reports auto-sync the catalog (the alternative to pasting the JSON).
    linkAgent: (hostEntryId: string, agentId: string) =>
      api.post<{ host_entry_id: string; agent_id: string }>(
        `/api/v1/access/pam/app-hosts/${hostEntryId}/agent`, { agent_id: agentId },
      ),
    unlinkAgent: (hostEntryId: string) =>
      api.delete<void>(`/api/v1/access/pam/app-hosts/${hostEntryId}/agent`),
  },
  quickLinks: {
    listMine: () => api.get<{ quick_links: QuickLink[] }>('/api/v1/access/quick-links/my'),
    list: () => api.get<{ quick_links: QuickLink[] }>('/api/v1/access/quick-links'),
    create: (body: QuickLinkInput) => api.post<{ id: string }>('/api/v1/access/quick-links', body),
    update: (id: string, body: QuickLinkInput) => api.put<{ status: string }>(`/api/v1/access/quick-links/${id}`, body),
    remove: (id: string) => api.delete<void>(`/api/v1/access/quick-links/${id}`),
  },
}

export interface QuickLink {
  id: string
  title: string
  description: string
  category: string
  icon: string
  type: 'external' | 'pam'
  url?: string
  pam_entry_id?: string
  pam_renderer?: string
  min_role: string
  sort_order: number
  enabled: boolean
  open_in_new: boolean
}

export interface QuickLinkInput {
  title: string
  description?: string
  category?: string
  icon?: string
  type: 'external' | 'pam'
  url?: string
  pam_entry_id?: string
  min_role?: string
  sort_order?: number
  enabled?: boolean
  open_in_new?: boolean
}

export interface PamBrokerStatus {
  available: boolean
  reach_modes: string[]
  // The PAM_REQUIRE_ZTNA mode as the SERVICE reads it (off | observe |
  // enforce), not the raw setting. Absent from an older service, in which case
  // the console refuses nothing.
  require_ztna?: string
  // The organization records every session, which the browser terminal cannot.
  records_every_session?: boolean
  direct_broker?: boolean
  ziti_broker?: boolean
}

// PAM connection-manager types
export interface PamEntryType {
  type: string
  kind: 'session' | 'credential' | 'info'
  label: string
  protocol?: string
  secret_label?: string
}

export interface SshCommandRuleInput {
  name: string
  scope_type: 'all' | 'entry' | 'folder' | 'tag'
  scope_value: string
  subject_type: '' | 'role' | 'group'
  subject_value: string
  match_type: 'prefix' | 'regex'
  pattern: string
  action: 'block' | 'alert' | 'require_approval' | 'allow'
  priority: number
  enabled: boolean
}

export interface SshCommandRule extends SshCommandRuleInput {
  id: string
}

// On which paths a launch of an entry with rules can be enforced; on the
// others it is refused.
export interface SshCommandEnforcement {
  browser_terminal: boolean
  guacamole: boolean
  guacamole_ziti: boolean
}

export interface SshCommandTestResult {
  action: '' | SshCommandRuleInput['action']
  rule_name: string
  matched_command: string
  rules_considered: number
}

export interface SshCommandApproval {
  id: string
  entry_name: string
  requester_id: string
  requester: string
  external: boolean
  rule_name: string
  command: string
  expires_at: string
  created_at: string
}

export interface PamFolder {
  id: string
  parent_id?: string
  name: string
  icon?: string
  description?: string
  entry_count: number
  created_at: string
  updated_at: string
}

export interface PamEntry {
  id: string
  folder_id?: string
  name: string
  entry_type: string
  kind: string
  description?: string
  tags: string[]
  hostname?: string
  port?: number
  username?: string
  domain?: string
  url?: string
  settings: Record<string, unknown>
  has_secret: boolean
  // The vault secret injected into sessions (id only), for its rotation policy.
  vault_secret_id?: string
  credential_entry_id?: string
  credential_entry_name?: string
  allow_reveal: boolean
  require_approval: boolean
  // A session on the entry waits until a moderator joins to watch it.
  require_moderator?: boolean
  record_session: boolean
  reach_mode: string
  dual_control_required?: boolean
  exclusive_checkout?: boolean
  break_glass_enabled?: boolean
  renderer?: string
  ziti_enabled: boolean
  favorite: boolean
  // How an RDP session checks the target's certificate, and what crosses a
  // session besides the screen (v239). Absent on an older service.
  rdp_cert_mode?: PamRdpCertMode
  rdp_cert_fingerprints?: string[]
  allow_copy?: boolean
  allow_paste?: boolean
  allow_file_transfer?: boolean
  // The grant actions the caller holds on the entry ('view', 'connect',
  // 'reveal', 'edit'), sent by the entry list. An administrator holds all.
  actions?: string[]
  last_connected_at?: string
  connect_count: number
  created_at: string
  updated_at: string
}

export interface PamEntryInput {
  folder_id?: string
  name: string
  entry_type: string
  description?: string
  tags?: string[]
  hostname?: string
  port?: number
  username?: string
  domain?: string
  url?: string
  settings?: Record<string, unknown>
  secret?: string
  credential_entry_id?: string
  allow_reveal?: boolean
  require_approval?: boolean
  require_moderator?: boolean
  record_session?: boolean
  dual_control_required?: boolean
  exclusive_checkout?: boolean
  break_glass_enabled?: boolean
  renderer?: string
  // Left out on update, the server keeps what the entry has.
  rdp_cert_mode?: PamRdpCertMode
  rdp_cert_fingerprints?: string[]
  allow_copy?: boolean
  allow_paste?: boolean
  allow_file_transfer?: boolean
}

export type PamRdpCertMode = 'verify' | 'pin' | 'ignore'

// The certificate an RDP entry's target presents, read for pinning.
export interface PamRdpCertificate {
  fingerprint: string
  subject: string
  issuer: string
  dns_names: string[]
  not_before: string
  not_after: string
  self_signed: boolean
  trusted: boolean
  trust_error?: string
  protocol: 'tls' | 'nla'
}

export interface PamConnectResult {
  launch_type: 'guacamole' | 'url'
  connect_url?: string
  url?: string
  entry_id: string
  session_id?: string
  credential_injected?: boolean
  recorded?: boolean
  approval_required?: boolean
  // How the broker will reach the target: 'ziti' means the connect URL points
  // at the overlay broker, which routes only for a machine running the OpenIDX
  // client. The session window needs this to explain a failure correctly — on
  // an overlay launch the usual cause is a client that is not running, not a
  // temporary fault. Absent on an older service; treated as not-overlay.
  reach_mode?: string
  // The watermark the server composed for this session (migration 242),
  // absent when the organization's policy asks for none.
  watermark?: { text: string }
}

export interface PamEntryGrant {
  id: string
  principal_type: string
  principal_id: string
  actions: string[]
  expires_at?: string
  granted_by?: string
  created_at: string
}

export interface PamAccessRequest {
  id: string
  entry_id: string
  entry_name: string
  entry_type: string
  requester_id: string
  // Who asked, and whether they are an external (vendor) user, whose launch
  // only their sponsor approves.
  requester?: string
  external?: boolean
  reason?: string
  status: string
  approver_id?: string
  decided_at?: string
  expires_at?: string
  created_at: string
}

// A live PAM entry session of an external user, as their sponsor sees it.
export interface SponsoredSession {
  id: string
  entry_id: string
  entry_name: string
  user_id: string
  user: string
  started_at: string
  recorded: boolean
  sponsor_notified_at?: string
}

// A moderation request waiting for a moderator: a route-based connection's
// (connection_id) or a PAM entry's (entry_id).
export interface PamModerationRequest {
  id: string
  connection_id?: string
  connection?: string
  entry_id?: string
  entry_name?: string
  requester_id: string
  requester?: string
  reason?: string
  created_at: string
  expires_at?: string
}

// An external user's moderation request, as their sponsor sees it.
export interface SponsoredModerationRequest {
  id: string
  entry_id: string
  entry_name: string
  user_id: string
  user: string
  reason?: string
  created_at: string
  expires_at?: string
}

// An entry moderation the caller joined and has not ended, with whether the
// session it admitted is live (so it can be watched).
export interface PamModeratedSession {
  id: string
  entry_id: string
  entry_name: string
  requester_id: string
  requester: string
  joined_at?: string
  session_live: boolean
}

// The state of one moderation request, which a launch waiting for its
// moderator polls.
export interface PamModerationStatus {
  id: string
  status: 'pending' | 'active' | 'ended' | 'expired' | 'denied'
  moderator_id?: string
  joined_at?: string
  expires_at?: string
}

export interface PamEntrySession {
  id: string
  entry_id: string
  entry_name: string
  user_id?: string
  protocol?: string
  credential_injected: boolean
  recording_available: boolean
  started_at: string
  ended_at?: string
  status: string
}

export interface PamImportResult {
  folders_created: number
  entries_created: number
  secrets_stored: number
  by_type: Record<string, number>
  skipped: Array<{ name: string; reason: string }>
}

// ---- Windows application delivery ----

export interface WindowsApp {
  id: string
  host_entry_id?: string
  host_name?: string
  pool_id?: string
  pool_name?: string
  alias: string
  display_name: string
  exec_path?: string
  args?: string
  working_dir?: string
  has_icon: boolean
  source: 'manual' | 'discovered'
  verified: boolean // alias seen in the host's TSAppAllowList — published & launchable
  status: 'active' | 'inconsistent' | 'disabled'
  require_approval?: boolean | null
  record_session?: boolean | null
  created_at: string
  updated_at: string
}

export interface WindowsAppInput {
  host_entry_id?: string
  pool_id?: string
  alias: string
  display_name: string
  exec_path?: string
  args?: string
  working_dir?: string
  require_approval?: boolean | null
  record_session?: boolean | null
}

export interface WindowsAppPool {
  id: string
  name: string
  description?: string
  placement: 'least_loaded' | 'round_robin'
  members: WindowsAppPoolMember[]
  created_at: string
  updated_at: string
}

export interface WindowsAppPoolMember {
  id: string
  host_entry_id: string
  host_name: string
  max_sessions: number
  active_sessions: number
}

export interface WindowsAppHostState {
  host_entry_id: string
  os_edition?: string
  nla_enabled?: boolean
  allow_unlisted_remote_programs?: boolean
  allowlist_enforced?: boolean
  published_app_count?: number
  checked_at?: string
}

// The end-user portal view of a launchable app — just what a tile needs.
export interface MyWindowsApp {
  id: string
  display_name: string
  alias: string
  host_name?: string
  pool_name?: string
  has_icon: boolean
  require_approval: boolean
}

// Which enrolled agent (if any) is bound to a host entry, so the console can
// show whether discovery auto-syncs from an agent vs. needs a manual paste.
export interface WindowsAppHostAgent {
  host_entry_id: string
  agent_id: string
  agent_status?: string
  last_seen_at?: string
}

// A launch either succeeds (guacamole) or reports a placement conflict the
// user must resolve. Mirrors PamConnectResult on success.
export interface WindowsAppLaunchResult {
  launch_type: 'guacamole'
  connect_url: string
  app_id: string
  host_entry_id: string
  host_name: string
  session_id?: string
  recorded: boolean
}

export interface WindowsAppLaunchConflict {
  reason: 'no_capacity' | 'user_session_conflict'
  message: string
  conflicts: Array<{
    host_entry_id: string
    host_name: string
    session_id: string
    app_name?: string
    started_at: string
  }>
}

// WebAuthn types
export interface WebAuthnCredential {
  id: string
  user_id: string
  credential_id: string
  name: string
  aaguid: string
  sign_count: number
  created_at: string
  last_used_at?: string
}

// Push MFA types
export interface PushMFADevice {
  id: string
  user_id: string
  device_name: string
  platform: string
  device_model: string
  enabled: boolean
  trusted: boolean
  created_at: string
  last_used_at?: string
}

export interface PushMFAEnrollment {
  device_token: string
  platform: 'ios' | 'android' | 'web'
  device_name: string
  device_model?: string
}

export interface PushEnrollmentTicket {
  enrollment_token: string
  expires_in: number
  qr_payload: string
}

export default axiosInstance
