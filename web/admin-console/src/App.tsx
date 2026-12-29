import { useEffect, Suspense } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { Layout } from '@/components/layout'
import { VendorAwareHome } from '@/components/vendor-aware-home'
import { LoadingSpinner } from '@/components/ui/loading-spinner'
import {
  Dashboard,
  VendorPortal,
  Users,
  Groups,
  Roles,
  Directories,
  ServiceAccounts,
  ExternalUsers,
  AccessReviews,
  Policies,
  ApprovalPolicies,
  CertificationCampaigns,
  Entitlements,
  ABACPolicies,
  SessionsAdmin,
  SecurityAlerts,
  PrivacyDashboard,
  ConsentManagement,
  AuditLogs,
  AuditDashboard,
  UnifiedAudit,
  AdminAuditLog,
  LoginAnalytics,
  AuthAnalytics,
  UsageAnalytics,
  RiskDashboard,
  ComplianceReports,
  ComplianceDashboard,
  Reports,
  Settings,
  Applications,
  QuickLinksAdmin,
  AppPublish,
  ZeroTrust,
  IdentityProviders,
  ProvisioningRules,
  LifecycleWorkflows,
  FederationConfig,
  SocialProviders,
  ProxyRoutes,
  UpstreamPools,
  ZitiSetup,
  Connectors,
  ZitiNetwork,
  NetworkTopology,
  OpsCockpit,
  NetworkPath, ZitiDiscovery,
  ZitiAIInsights,
  BrowzerManagement,
  Certificates,
  Devices,
  AgentFleet,
  KioskPolicies,
  RemoteSupport,
  RemoteSupportPopout,
  PamSessionWindow,
  MFAManagement,
  RiskPolicies,
  LoginAnomalies,
  HardwareTokens,
  DeviceTrustApproval,
  MFABypassCodes,
  PasswordlessSettings,
  SecurityKeys,
  PushDevices,
  AIAgents,
  ISPMDashboard,
  AIRecommendations,
  AIIdentityIntelligence,
  MySecurity,
  PredictiveAnalytics,
  SAMLServiceProviders,
  BulkOperations,
  EmailTemplates,
  LifecyclePolicies,
  AttestationCampaigns,
  AuditArchival,
  VaultSecrets,
  APIExplorer,
  OAuthPlayground,
  DeveloperSettings,
  ErrorCatalog,
  APIDocs,
  SystemHealth,
  EnforcementPage,
  Organizations,
  Delegations,
  Webhooks,
  TenantManagement,
  NotificationAdmin,
  Login,
  Landing,
  ForgotPassword,
  ResetPassword,
  MagicLinkVerify,
  AcceptInvite,
  UserProfile,
  MyAccess,
  MyDevices,
  AddDevice,
  MyNetwork,
  AssistConfirm,
  MyPrivileged,
  TrustedBrowsers,
  DeviceAuthorization,
  AccessRequests,
  AssignmentReport,
  NotificationCenter,
  NotificationPreferences,
  ReviewDetail,
  UserAccess360,
  RotationPolicies,
  GuacamoleSessions,
  PAMDashboard,
  PamConnections,
  WindowsApps,
} from '@/pages'
import { useAppStore } from '@/lib/store'
import { hasMinRole } from '@/lib/roles'
import { useAuth } from '@/lib/auth'

// ProtectedRoute wrapper component that checks authentication before rendering
// This prevents admin URLs from being accessible without proper authentication
interface ProtectedRouteProps {
  children: React.ReactNode
}

function ProtectedRoute({ children }: ProtectedRouteProps) {
  const { isAuthenticated, isLoading } = useAuth()

  // Show loading state while checking authentication
  if (isLoading) {
    return (
      <div className="flex h-screen items-center justify-center bg-gray-50">
        <div className="text-center">
          <div className="h-12 w-12 animate-spin rounded-full border-4 border-blue-600 border-t-transparent mx-auto" />
          <p className="mt-4 text-gray-600">Verifying authentication...</p>
        </div>
      </div>
    )
  }

  // Redirect to login if not authenticated
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />
  }

  return <>{children}</>
}

// AdminRoute wrapper for pages that must never render for non-admins.
// The backend still enforces authorization (403) — this guard just keeps
// admin-only consoles from mounting client-side for regular users.
//
// It used to ask `hasRole('admin')`, which is a literal membership test
// (lib/auth.tsx: `roles.includes(role)`), not a hierarchy one. A token
// carrying `["super_admin"]` and nothing else — which the backend issues and
// internal/auth/context_test.go pins — does not include the string "admin",
// so the highest-privileged operator in the product was redirected away from
// Vault Secrets, the PAM dashboard and Rotation Policies. `hasMinRole` reads
// the same hierarchy the backend uses (super_admin 4 > admin 3 > operator 2 >
// auditor 1 > user 0), so a super-admin passes an admin gate by being above
// it rather than by happening to carry the same word.
//
// Exported for App.admin-route.test.tsx: a guard that decides who reaches
// the credential vault deserves a test that renders it, not a grep.
export function AdminRoute({ children }: ProtectedRouteProps) {
  const { user } = useAuth()

  if (!hasMinRole(user?.roles, 'admin')) {
    return <Navigate to="/dashboard" replace />
  }

  return <>{children}</>
}

function App() {
  const { theme } = useAppStore()
  const { isAuthenticated, isLoading } = useAuth()

  // Apply theme
  useEffect(() => {
    const root = document.documentElement
    const isDark =
      theme === 'dark' ||
      (theme === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches)

    root.classList.toggle('dark', isDark)
  }, [theme])

  // Loading state
  if (isLoading) {
    return (
      <div className="flex h-screen items-center justify-center bg-gray-50">
        <div className="text-center">
          <div className="h-12 w-12 animate-spin rounded-full border-4 border-blue-600 border-t-transparent mx-auto" />
          <p className="mt-4 text-gray-600">Loading...</p>
        </div>
      </div>
    )
  }

  return (
    <Suspense
      fallback={
        <div className="flex h-screen items-center justify-center">
          <LoadingSpinner size="lg" />
        </div>
      }
    >
      <Routes>
        {/* Public routes */}
      <Route path="/login" element={<Login />} />
      <Route path="/landing" element={<Landing />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/magic-link-verify" element={<MagicLinkVerify />} />
      {/* The invitation email links here (internal/email: /accept-invite?token=).
          Public: the token in the link is the credential. */}
      <Route path="/accept-invite" element={<AcceptInvite />} />

      {/* Standalone pop-out viewer: protected but chrome-less (no sidebar), so
          a relay session can live in its own window / second monitor. */}
      <Route
        path="/remote-support/live"
        element={
          <ProtectedRoute>
            <RemoteSupportPopout />
          </ProtectedRoute>
        }
      />

      {/* Standalone PAM session window: protected but chrome-less, so each
          launched connection lives in its own OS window. It frames the guac
          client itself (never guac's own chrome) and gets the connect URL
          from the window that opened it, not from its own URL. */}
      <Route
        path="/pam-session"
        element={
          <ProtectedRoute>
            <PamSessionWindow />
          </ProtectedRoute>
        }
      />

      {/* Protected routes with auth guard */}
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<VendorAwareHome><Dashboard /></VendorAwareHome>} />
        <Route path="vendor" element={<VendorPortal />} />

        {/* My Pages (user-facing) */}
        <Route path="profile" element={<UserProfile />} />
        {/* My Apps merged into My Network (now "My Apps & Network"). Redirect old bookmarks. */}
        <Route path="app-launcher" element={<Navigate to="/my-network" replace />} />
        {/* Quick Links folded into My Apps & Network. Redirect old bookmarks. */}
        <Route path="quick-links" element={<Navigate to="/my-network" replace />} />
        <Route path="quick-links-admin" element={<AdminRoute><QuickLinksAdmin /></AdminRoute>} />
        <Route path="my-access" element={<MyAccess />} />
        {/* My Privileged Access folded into My Apps & Network. Redirect old bookmarks. */}
        <Route path="my-privileged-access" element={<Navigate to="/my-privileged" replace />} />
        <Route path="my-devices" element={<MyDevices />} />
        <Route path="add-device" element={<AddDevice />} />
        <Route path="my-network" element={<MyNetwork />} />
        {/* Confirms a card an outside AI client prepared (MCP). */}
        <Route path="assist/confirm/:id" element={<AssistConfirm />} />
        <Route path="my-privileged" element={<MyPrivileged />} />
        <Route path="my-security" element={<MySecurity />} />
        <Route path="trusted-browsers" element={<TrustedBrowsers />} />
        {/* RFC 8628 verification page. The path must stay "/device": it is what
            deviceVerificationURI prints on the device's screen, and a user
            reading it off a television cannot correct a mismatch. */}
        <Route path="device" element={<DeviceAuthorization />} />
        <Route path="access-requests" element={<AccessRequests />} />
        <Route path="notification-center" element={<NotificationCenter />} />

        {/* Identity Management - Admin Protected */}
        <Route path="users" element={<Users />} />
        <Route path="groups" element={<Groups />} />
        <Route path="roles" element={<Roles />} />
        <Route path="directories" element={<Directories />} />
        <Route path="service-accounts" element={<ServiceAccounts />} />
        <Route path="external-users" element={<AdminRoute><ExternalUsers /></AdminRoute>} />

        {/* Applications - Admin Protected. The OAuth client, SAML service
            provider, proxy route and upstream pool APIs answer administrators
            only, reads included, so these pages sit behind AdminRoute rather
            than rendering broken for anyone else. */}
        <Route path="applications" element={<AdminRoute><Applications /></AdminRoute>} />
        <Route path="assignment-report" element={<AssignmentReport />} />
        <Route path="identity-providers" element={<IdentityProviders />} />
        <Route path="provisioning-rules" element={<ProvisioningRules />} />
        <Route path="lifecycle-workflows" element={<LifecycleWorkflows />} />
        <Route path="social-providers" element={<SocialProviders />} />
        <Route path="federation-config" element={<FederationConfig />} />

        {/* Network & Access - Admin Protected */}
        <Route path="zero-trust" element={<ZeroTrust />} />
        <Route path="proxy-routes" element={<AdminRoute><ProxyRoutes /></AdminRoute>} />
        <Route path="upstream-pools" element={<AdminRoute><UpstreamPools /></AdminRoute>} />
        <Route path="ziti-setup" element={<ZitiSetup />} />
        <Route path="connectors" element={<Connectors />} />
        <Route path="ziti-network" element={<ZitiNetwork />} />
        <Route path="network-topology" element={<NetworkTopology />} />
        <Route path="ops-cockpit" element={<OpsCockpit />} />
        <Route path="ziti-discovery" element={<ZitiDiscovery />} />
        <Route path="network-path" element={<AdminRoute><NetworkPath /></AdminRoute>} />
        <Route path="ziti-ai-insights" element={<ZitiAIInsights />} />
        <Route path="browzer-management" element={<BrowzerManagement />} />
        <Route path="app-publish" element={<AppPublish />} />
        <Route path="certificates" element={<Certificates />} />
        <Route path="devices" element={<Devices />} />
        <Route path="agent-fleet" element={<AgentFleet />} />
        <Route path="kiosk-policies" element={<KioskPolicies />} />
        <Route path="remote-support" element={<RemoteSupport />} />

        {/* Governance - Admin Protected */}
        <Route path="policies" element={<Policies />} />
        <Route path="approval-policies" element={<ApprovalPolicies />} />
        <Route path="access-reviews" element={<AccessReviews />} />
        <Route path="certification-campaigns" element={<CertificationCampaigns />} />
        <Route path="entitlements" element={<Entitlements />} />
        <Route path="abac-policies" element={<ABACPolicies />} />
        <Route path="sessions" element={<SessionsAdmin />} />
        <Route path="security-alerts" element={<SecurityAlerts />} />
        <Route path="privacy-dashboard" element={<PrivacyDashboard />} />
        <Route path="consent-management" element={<ConsentManagement />} />

        {/* Security & MFA - Admin Protected */}
        <Route path="mfa-management" element={<MFAManagement />} />
        <Route path="risk-policies" element={<RiskPolicies />} />
        <Route path="login-anomalies" element={<LoginAnomalies />} />
        <Route path="hardware-tokens" element={<HardwareTokens />} />
        <Route path="device-trust-approval" element={<DeviceTrustApproval />} />
        <Route path="mfa-bypass-codes" element={<MFABypassCodes />} />
        <Route path="passwordless-settings" element={<PasswordlessSettings />} />
        <Route path="security-keys" element={<SecurityKeys />} />
        <Route path="push-devices" element={<PushDevices />} />

        {/* Audit & Reports - Admin Protected */}
        <Route path="audit-logs" element={<AuditLogs />} />
        <Route path="audit/dashboard" element={<AuditDashboard />} />
        <Route path="unified-audit" element={<UnifiedAudit />} />
        <Route path="admin-audit-log" element={<AdminAuditLog />} />
        <Route path="login-analytics" element={<LoginAnalytics />} />
        <Route path="auth-analytics" element={<AuthAnalytics />} />
        <Route path="usage-analytics" element={<UsageAnalytics />} />
        <Route path="risk-dashboard" element={<RiskDashboard />} />
        <Route path="compliance-reports" element={<ComplianceReports />} />
        <Route path="compliance-dashboard" element={<ComplianceDashboard />} />
        <Route path="reports" element={<Reports />} />

        {/* AI & Intelligence - Admin Protected */}
        <Route path="ai-agents" element={<AIAgents />} />
        <Route path="ispm" element={<ISPMDashboard />} />
        <Route path="ai-recommendations" element={<AIRecommendations />} />
        <Route path="ai-intelligence" element={<AIIdentityIntelligence />} />
        <Route path="predictive-analytics" element={<PredictiveAnalytics />} />

        {/* Enterprise - Admin Protected */}
        <Route path="saml-service-providers" element={<AdminRoute><SAMLServiceProviders /></AdminRoute>} />
        <Route path="bulk-operations" element={<BulkOperations />} />
        <Route path="email-templates" element={<EmailTemplates />} />
        <Route path="lifecycle-policies" element={<LifecyclePolicies />} />
        <Route path="attestation-campaigns" element={<AttestationCampaigns />} />
        <Route path="audit-archival" element={<AuditArchival />} />

        {/* Privileged Access - Admin Protected */}
        <Route path="pam-dashboard" element={<AdminRoute><PAMDashboard /></AdminRoute>} />
        <Route path="pam-connections" element={<PamConnections />} />
        <Route path="windows-apps" element={<WindowsApps />} />
        {/* My Windows Apps folded into My Apps & Network. Redirect old bookmarks. */}
        <Route path="my-apps" element={<Navigate to="/my-network" replace />} />
        <Route path="vault-secrets" element={<AdminRoute><VaultSecrets /></AdminRoute>} />
        <Route path="rotation-policies" element={<AdminRoute><RotationPolicies /></AdminRoute>} />
        <Route path="guacamole-sessions" element={<AdminRoute><GuacamoleSessions /></AdminRoute>} />

        {/* Developer - Admin Protected */}
        <Route path="api-explorer" element={<APIExplorer />} />
        <Route path="oauth-playground" element={<OAuthPlayground />} />
        <Route path="developer-settings" element={<DeveloperSettings />} />
        <Route path="error-catalog" element={<ErrorCatalog />} />
        <Route path="api-docs" element={<APIDocs />} />

        {/* System - Admin Protected */}
        <Route path="system-health" element={<SystemHealth />} />
        <Route path="enforcement" element={<EnforcementPage />} />
        <Route path="organizations" element={<Organizations />} />
        {/* Branding consolidated into Tenant Management. Keep the route as a
            redirect so old links/bookmarks still resolve. */}
        <Route path="branding" element={<Navigate to="/tenant-management" replace />} />
        <Route path="delegations" element={<Delegations />} />
        <Route path="webhooks" element={<Webhooks />} />
        <Route path="settings" element={<Settings />} />
        <Route path="tenant-management" element={<TenantManagement />} />
        <Route path="notification-admin" element={<NotificationAdmin />} />

        {/* Additional Routes */}
        <Route path="notification-preferences" element={<NotificationPreferences />} />
        <Route path="reviews/:id" element={<ReviewDetail />} />
        <Route path="users/:id/access-360" element={<AdminRoute><UserAccess360 /></AdminRoute>} />

        {/* Catch all - redirect to dashboard */}
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>

      {/* Root redirect */}
      <Route path="*" element={<Navigate to={isAuthenticated ? "/dashboard" : "/login"} replace />} />
    </Routes>
    </Suspense>
  )
}

export default App
