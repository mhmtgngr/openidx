import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Shield, Key, Smartphone, Mail, Fingerprint, Plus, Edit2, Trash2, CheckCircle2, XCircle, Users, RotateCcw } from 'lucide-react'
import { Card, CardContent } from '../components/ui/card'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Badge } from '../components/ui/badge'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '../components/ui/dialog'
import { Switch } from '../components/ui/switch'
import { Label } from '../components/ui/label'
import { Checkbox } from '../components/ui/checkbox'
import { LoadingSpinner } from '../components/ui/loading-spinner'
import { QueryError } from '../components/query-error'
import { ConfirmAction } from '../components/confirm-action'
import { api } from '../lib/api'
import { listAllApplications } from '../lib/applications'
import { useAuth } from '../lib/auth'
import { useToast } from '../hooks/use-toast'

interface EnrollmentStats {
  total_users: number
  mfa_enabled_count: number
  totp_count: number
  sms_count: number
  email_otp_count: number
  push_count: number
  webauthn_count: number
}

interface MFAPolicy {
  id: string
  name: string
  description: string
  enabled: boolean
  priority: number
  conditions: Record<string, unknown> & Partial<Record<AudienceKey, string[]>>
  required_methods: string[]
  grace_period_hours: number
  created_at: string
  updated_at: string
}

interface UserMFAStatus {
  user_id: string
  username: string
  email: string
  totp_enabled: boolean
  sms_enabled: boolean
  email_otp_enabled: boolean
  push_enabled: boolean
  webauthn_enabled: boolean
}

// What a policy does at password sign-in (evaluateMFA). With no required
// methods, every user who has a second factor enrolled is challenged, and any
// enrolled factor satisfies it. With required methods, only those do; a user
// who has none of them gets the grace period, from their first sign-in under
// the policy, to add one, and is refused after it unless they have a bypass
// code. Of the conditions, groups is enforced: the policy then applies only to
// members of the named groups. The others are not, so the form offers only
// groups (#990).
const emptyPolicy: Partial<MFAPolicy> = {
  name: '',
  description: '',
  enabled: true,
  priority: 100,
  required_methods: [],
  grace_period_hours: 0,
}

// The methods a policy can require, in the order the form lists them.
const policyMethods = ['totp', 'webauthn', 'push', 'sms', 'email']

// The API's bound on the grace period: 30 days.
const maxGraceHours = 720

// The conditions that scope a policy to a population (B3.1). Every one present
// has to match. A sign-in without an identity provider or an application never
// matches an IdP or application condition.
const audienceKeys = ['groups', 'roles', 'user_types', 'vendor_org_ids', 'idp_ids', 'client_ids'] as const
type AudienceKey = (typeof audienceKeys)[number]
const userTypes = ['internal', 'external', 'service']

// policyAudience is the population conditions a policy stores.
function policyAudience(p: Pick<MFAPolicy, 'conditions'>): Partial<Record<AudienceKey, string[]>> {
  const out: Partial<Record<AudienceKey, string[]>> = {}
  for (const k of audienceKeys) {
    const v = p.conditions?.[k]
    if (Array.isArray(v)) {
      const list = v.filter((x): x is string => typeof x === 'string')
      if (list.length > 0) out[k] = list
    }
  }
  return out
}

interface Option {
  value: string
  label: string
}

// asOptions reads a list endpoint that answers a bare array or wraps it
// (data, or a named key) into checkbox options.
function asOptions(v: unknown, key: string, valueField: string, labelFields: string[]): Option[] {
  const obj = v as Record<string, unknown> | null
  const list = Array.isArray(v)
    ? v
    : Array.isArray(obj?.[key])
      ? (obj?.[key] as unknown[])
      : Array.isArray(obj?.data)
        ? (obj?.data as unknown[])
        : []
  return list
    .map((x) => {
      const r = x as Record<string, unknown>
      const value = String(r[valueField] ?? '')
      const label = labelFields.map((f) => r[f]).find((l) => typeof l === 'string' && l !== '') as string | undefined
      return { value, label: label ?? value }
    })
    .filter((o) => o.value !== '')
}

// policyGroups is the groups a policy is scoped to; empty means everyone.
function policyGroups(p: Pick<MFAPolicy, 'conditions'>): string[] {
  const groups = p.conditions?.groups
  return Array.isArray(groups) ? groups.filter((g): g is string => typeof g === 'string') : []
}

// storesUnenforcedConditions reports a policy written before #990 that still
// stores conditions other than groups, which nothing enforces, so the table
// can say so.
function storesUnenforcedConditions(p: Pick<MFAPolicy, 'conditions'>): boolean {
  return Object.keys(p.conditions ?? {}).some((k) => !(audienceKeys as readonly string[]).includes(k))
}

interface GroupOption {
  id: string
  name: string
}

// The groups endpoint answers a bare array, or wraps it in data; either way a
// group's name is displayName, or name on older rows.
function asGroupOptions(v: unknown): GroupOption[] {
  const list = Array.isArray(v) ? v : Array.isArray((v as { data?: unknown })?.data) ? (v as { data: unknown[] }).data : []
  return list
    .map((g) => {
      const r = g as { id?: unknown; displayName?: unknown; name?: unknown }
      return { id: String(r.id ?? ''), name: String(r.displayName ?? r.name ?? '') }
    })
    .filter((g) => g.name !== '')
}

function sameMethods(a: string[] = [], b: string[] = []): boolean {
  return a.length === b.length && a.every((m) => b.includes(m))
}

export default function MFAManagement() {
  const { t } = useTranslation()
  const methodLabels: Record<string, string> = {
    totp: t('pages.mfaManagement.methods.totp'),
    sms: t('pages.mfaManagement.methods.sms'),
    email: t('pages.mfaManagement.methods.email'),
    push: t('pages.mfaManagement.methods.push'),
    webauthn: t('pages.mfaManagement.methods.webauthn'),
  }
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const { user: me } = useAuth()

  // Policy dialog state
  const [policyDialogOpen, setPolicyDialogOpen] = useState(false)
  const [selectedPolicy, setSelectedPolicy] = useState<MFAPolicy | null>(null)
  const [formData, setFormData] = useState<Partial<MFAPolicy>>(emptyPolicy)
  const [groupFilter, setGroupFilter] = useState('')


  // Pagination state for policies and users
  const [policyPage, setPolicyPage] = useState(1)
  const [userPage, setUserPage] = useState(1)
  const pageSize = 20

  // Fetch enrollment stats
  const { data: statsData, isLoading: statsLoading, isError: statsIsError, error: statsError } = useQuery({
    queryKey: ['mfa-enrollment-stats'],
    queryFn: () => api.get<EnrollmentStats>('/api/v1/mfa/enrollment-stats'),
  })

  const stats: EnrollmentStats = statsData || {
    total_users: 0,
    mfa_enabled_count: 0,
    totp_count: 0,
    sms_count: 0,
    email_otp_count: 0,
    push_count: 0,
    webauthn_count: 0,
  }

  const mfaPercentage = stats.total_users > 0
    ? Math.round((stats.mfa_enabled_count / stats.total_users) * 100)
    : 0

  // Fetch policies
  const { data: policiesData, isLoading: policiesLoading, isError: policiesIsError, error: policiesError } = useQuery({
    queryKey: ['mfa-policies', policyPage],
    queryFn: () =>
      api.get<{ policies: MFAPolicy[]; total: number; page: number; page_size: number }>(
        `/api/v1/mfa/policies?page=${policyPage}&page_size=${pageSize}`
      ),
  })

  const policies = policiesData?.policies || []
  const policiesTotalPages = Math.ceil((policiesData?.total || 0) / pageSize)

  // Groups a policy can be scoped to; loaded while the dialog is open.
  const { data: groupsData, isError: groupsFailed } = useQuery({
    queryKey: ['mfa-policy-groups'],
    queryFn: () => api.get<unknown>('/api/v1/identity/groups'),
    enabled: policyDialogOpen,
    staleTime: 60_000,
  })
  const groupOptions = asGroupOptions(groupsData)
  const selectedGroups = formData.conditions?.groups ?? []
  const visibleGroups = groupOptions.filter((g) =>
    g.name.toLowerCase().includes(groupFilter.trim().toLowerCase()),
  )

  // The other populations a policy can be scoped to; loaded while the dialog is open.
  const { data: vendorData } = useQuery({
    queryKey: ['mfa-policy-vendor-orgs'],
    queryFn: () => api.get<unknown>('/api/v1/identity/vendor-orgs'),
    enabled: policyDialogOpen,
    staleTime: 60_000,
  })
  const { data: idpData } = useQuery({
    queryKey: ['mfa-policy-idps'],
    queryFn: () => api.get<unknown>('/api/v1/identity/providers'),
    enabled: policyDialogOpen,
    staleTime: 60_000,
  })
  const { data: roleData } = useQuery({
    queryKey: ['mfa-policy-roles'],
    queryFn: () => api.get<unknown>('/api/v1/identity/roles?limit=100'),
    enabled: policyDialogOpen,
    staleTime: 60_000,
  })
  const { data: appData } = useQuery({
    queryKey: ['mfa-policy-applications'],
    queryFn: () => listAllApplications<unknown>(),
    enabled: policyDialogOpen,
    staleTime: 60_000,
  })
  const audienceOptions: Record<Exclude<AudienceKey, 'groups'>, Option[]> = {
    roles: asOptions(roleData, 'roles', 'name', ['name']),
    user_types: userTypes.map((u) => ({ value: u, label: t(`pages.mfaManagement.dialog.userType.${u}`) })),
    vendor_org_ids: asOptions(vendorData, 'vendor_organizations', 'id', ['name', 'display_name']),
    idp_ids: asOptions(idpData, 'providers', 'id', ['name', 'display_name']),
    client_ids: asOptions(appData, 'applications', 'client_id', ['name']),
  }

  // Fetch user MFA status
  const { data: usersData, isLoading: usersLoading, isError: usersIsError, error: usersError } = useQuery({
    queryKey: ['mfa-user-status', userPage],
    queryFn: () =>
      api.get<{ users: UserMFAStatus[]; total: number; page: number; page_size: number }>(
        `/api/v1/mfa/user-status?page=${userPage}&page_size=${pageSize}`
      ),
  })

  const users = usersData?.users || []
  const usersTotalPages = Math.ceil((usersData?.total || 0) / pageSize)

  // Mutations
  const createPolicyMutation = useMutation({
    mutationFn: (data: Partial<MFAPolicy>) => api.post('/api/v1/mfa/policies', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['mfa-policies'] })
      toast({ title: t('common.success'), description: t('pages.mfaManagement.toasts.created') })
      setPolicyDialogOpen(false)
      setFormData(emptyPolicy)
    },
    onError: (error: Error) => {
      toast({ variant: 'destructive', title: t('common.error'), description: error.message })
    },
  })

  const updatePolicyMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<MFAPolicy> }) =>
      api.put(`/api/v1/mfa/policies/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['mfa-policies'] })
      toast({ title: t('common.success'), description: t('pages.mfaManagement.toasts.updated') })
      setPolicyDialogOpen(false)
    },
    onError: (error: Error) => {
      toast({ variant: 'destructive', title: t('common.error'), description: error.message })
    },
  })

  const deletePolicyMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/api/v1/mfa/policies/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['mfa-policies'] })
      toast({ title: t('common.success'), description: t('pages.mfaManagement.toasts.deleted') })
    },
    onError: (error: Error) => {
      toast({ variant: 'destructive', title: t('common.error'), description: error.message })
    },
  })

  // An administrator's reset of another user's second factors. Every factor
  // goes: the help-desk case is a lost or replaced phone, and a half-reset
  // account is the failure the endpoint exists to prevent. Your own factors
  // change from your profile, which asks for your password.
  const resetMFAMutation = useMutation({
    mutationFn: (u: UserMFAStatus) =>
      api.post<{ total_removed: number }>(`/api/v1/identity/users/${encodeURIComponent(u.user_id)}/mfa/reset`, {}),
    onSuccess: (res, u) => {
      queryClient.invalidateQueries({ queryKey: ['mfa-user-status'] })
      queryClient.invalidateQueries({ queryKey: ['mfa-enrollment-stats'] })
      toast({
        title: t('common.success'),
        description: t('pages.mfaManagement.users.reset.done', { name: u.username, count: res?.total_removed ?? 0 }),
      })
    },
    onError: (error: Error) => {
      toast({ variant: 'destructive', title: t('common.error'), description: error.message })
    },
  })

  const openCreatePolicy = () => {
    setSelectedPolicy(null)
    setFormData(emptyPolicy)
    setGroupFilter('')
    setPolicyDialogOpen(true)
  }

  const openEditPolicy = (policy: MFAPolicy) => {
    setSelectedPolicy(policy)
    // Only what the form edits is sent back. Groups are edited; any other
    // stored condition, which nothing enforces, is left as it is rather than
    // re-submitted.
    const audience = policyAudience(policy)
    setFormData({
      name: policy.name,
      description: policy.description,
      enabled: policy.enabled,
      priority: policy.priority,
      required_methods: [...(policy.required_methods ?? [])],
      grace_period_hours: policy.grace_period_hours ?? 0,
      ...(Object.keys(audience).length > 0 ? { conditions: audience } : {}),
    })
    setGroupFilter('')
    setPolicyDialogOpen(true)
  }

  const toggleAudience = (key: AudienceKey, value: string, checked: boolean) => {
    const current = formData.conditions?.[key] ?? []
    const next = checked ? [...current.filter((v) => v !== value), value] : current.filter((v) => v !== value)
    const conditions: Partial<Record<AudienceKey, string[]>> = { ...policyAudience({ conditions: formData.conditions ?? {} }) }
    if (next.length > 0) conditions[key] = next
    else delete conditions[key]
    const { conditions: _dropped, ...rest } = formData
    setFormData(Object.keys(conditions).length > 0 ? { ...rest, conditions } : rest)
  }
  const toggleGroup = (name: string, checked: boolean) => toggleAudience('groups', name, checked)

  // A grace period is the time to add a required method, so a policy with none
  // has none: unchecking the last method clears it.
  const toggleMethod = (method: string, checked: boolean) => {
    const current = formData.required_methods || []
    const updated = checked
      ? policyMethods.filter((m) => m === method || current.includes(m))
      : current.filter((m) => m !== method)
    setFormData({
      ...formData,
      required_methods: updated,
      grace_period_hours: updated.length === 0 ? 0 : formData.grace_period_hours,
    })
  }

  const hasMethods = (formData.required_methods?.length ?? 0) > 0
  const graceHours = formData.grace_period_hours ?? 0
  const graceInvalid = !Number.isInteger(graceHours) || graceHours < 0 || graceHours > maxGraceHours
  const methodsChanged =
    selectedPolicy !== null && !sameMethods(selectedPolicy.required_methods, formData.required_methods)


  const handleSavePolicy = () => {
    if (selectedPolicy) {
      // Groups removed from a policy that had them: send an empty object, or
      // the stored ones would stay.
      const data =
        Object.keys(policyAudience({ conditions: formData.conditions ?? {} })).length === 0 &&
        Object.keys(policyAudience(selectedPolicy)).length > 0
          ? { ...formData, conditions: {} }
          : formData
      updatePolicyMutation.mutate({ id: selectedPolicy.id, data })
    } else {
      createPolicyMutation.mutate(formData)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">{t('nav.items.mfaManagement')}</h1>
        <p className="text-muted-foreground">{t('pages.mfaManagement.subtitle')}</p>
      </div>

      <Tabs defaultValue="enrollment">
        <TabsList>
          <TabsTrigger value="enrollment">
            <Shield className="mr-2 h-4 w-4" />
            {t('pages.mfaManagement.tabs.enrollment')}
          </TabsTrigger>
          <TabsTrigger value="policies">
            <Key className="mr-2 h-4 w-4" />
            {t('pages.mfaManagement.tabs.policies')}
          </TabsTrigger>
          <TabsTrigger value="users">
            <Users className="mr-2 h-4 w-4" />
            {t('pages.mfaManagement.tabs.users')}
          </TabsTrigger>
        </TabsList>

        {/* Tab 1: Enrollment Overview */}
        <TabsContent value="enrollment">
          {statsLoading ? (
            <div className="flex flex-col items-center justify-center py-12">
              <LoadingSpinner size="lg" />
              <p className="mt-4 text-sm text-muted-foreground">{t('pages.mfaManagement.enrollment.loading')}</p>
            </div>
          ) : statsIsError ? (
            <QueryError error={statsError} resource={t('pages.mfaManagement.enrollment.resourceName')} />
          ) : (
            <div className="grid gap-4 md:grid-cols-4">
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.total_users}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.totalUsers')}</p>
                    </div>
                    <Users className="h-8 w-8 text-muted-foreground" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.mfa_enabled_count}</div>
                      <p className="text-xs text-muted-foreground">
                        {t('pages.mfaManagement.enrollment.mfaEnabled', { pct: mfaPercentage })}
                      </p>
                    </div>
                    <Shield className="h-8 w-8 text-green-500" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.totp_count}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.totp')}</p>
                    </div>
                    <Key className="h-8 w-8 text-blue-500" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.sms_count}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.sms')}</p>
                    </div>
                    <Smartphone className="h-8 w-8 text-purple-500" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.email_otp_count}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.emailOtp')}</p>
                    </div>
                    <Mail className="h-8 w-8 text-orange-500" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.push_count}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.push')}</p>
                    </div>
                    <Smartphone className="h-8 w-8 text-teal-500" />
                  </div>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-2xl font-bold">{stats.webauthn_count}</div>
                      <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.enrollment.webauthn')}</p>
                    </div>
                    <Fingerprint className="h-8 w-8 text-indigo-500" />
                  </div>
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>

        {/* Tab 2: MFA Policies */}
        <TabsContent value="policies">
          <Card>
            <div className="flex items-center justify-between p-6 pb-0">
              <h2 className="text-lg font-semibold">{t('pages.mfaManagement.policies.title')}</h2>
              <Button onClick={openCreatePolicy}>
                <Plus className="mr-2 h-4 w-4" />
                {t('pages.mfaManagement.policies.create')}
              </Button>
            </div>
            <CardContent className="pt-6">
              <p className="mb-4 text-sm text-muted-foreground">{t('pages.mfaManagement.policies.whatItDoes')}</p>
              {policiesLoading ? (
                <div className="flex flex-col items-center justify-center py-12">
                  <LoadingSpinner size="lg" />
                  <p className="mt-4 text-sm text-muted-foreground">{t('pages.mfaManagement.policies.loading')}</p>
                </div>
              ) : policiesIsError ? (
                <QueryError error={policiesError} resource={t('pages.mfaManagement.policies.resourceName')} />
              ) : policies.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                  <Key className="h-12 w-12 text-muted-foreground/40 mb-3" />
                  <p className="font-medium">{t('pages.mfaManagement.policies.empty')}</p>
                  <p className="text-sm">{t('pages.mfaManagement.policies.emptyHint')}</p>
                </div>
              ) : (
                <>
                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('pages.mfaManagement.policies.table.name')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.policies.table.description')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.policies.table.methods')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.policies.table.gracePeriod')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.policies.table.priority')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.policies.table.enabled')}</TableHead>
                          <TableHead className="w-[100px]">{t('pages.mfaManagement.policies.table.actions')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {policies.map((policy) => (
                          <TableRow key={policy.id}>
                            <TableCell className="font-medium">
                              {policy.name}
                              {policyGroups(policy).length > 0 && (
                                <Badge
                                  variant="secondary"
                                  className="ml-2 text-xs"
                                  title={t('pages.mfaManagement.policies.groupsBody')}
                                >
                                  {t('pages.mfaManagement.policies.groupsBadge', { names: policyGroups(policy).join(', ') })}
                                </Badge>
                              )}
                              {(['roles', 'user_types', 'vendor_org_ids', 'idp_ids', 'client_ids'] as const)
                                .filter((k) => (policyAudience(policy)[k]?.length ?? 0) > 0)
                                .map((k) => (
                                  <Badge key={k} variant="secondary" className="ml-2 text-xs">
                                    {t(`pages.mfaManagement.dialog.audience.${k}`)}: {policyAudience(policy)[k]!.length}
                                  </Badge>
                                ))}
                              {storesUnenforcedConditions(policy) && (
                                <Badge
                                  variant="outline"
                                  className="ml-2 text-xs"
                                  title={t('pages.mfaManagement.policies.notEnforcedBody')}
                                >
                                  {t('pages.mfaManagement.policies.notEnforcedBadge')}
                                </Badge>
                              )}
                            </TableCell>
                            <TableCell className="text-sm text-muted-foreground max-w-[200px] truncate">
                              {policy.description}
                            </TableCell>
                            <TableCell>
                              {(policy.required_methods?.length ?? 0) > 0 ? (
                                <div className="flex flex-wrap gap-1">
                                  {policy.required_methods.map((method) => (
                                    <Badge key={method} variant="outline">
                                      {methodLabels[method] || method}
                                    </Badge>
                                  ))}
                                </div>
                              ) : (
                                <span className="text-sm text-muted-foreground">
                                  {t('pages.mfaManagement.policies.anyFactor')}
                                </span>
                              )}
                            </TableCell>
                            <TableCell className="text-sm">
                              {(policy.required_methods?.length ?? 0) > 0
                                ? policy.grace_period_hours > 0
                                  ? t('pages.mfaManagement.policies.graceHours', { n: policy.grace_period_hours })
                                  : t('pages.mfaManagement.policies.noGrace')
                                : ''}
                            </TableCell>
                            <TableCell>
                              <span className="text-xs font-mono bg-muted px-2 py-1 rounded">
                                #{policy.priority}
                              </span>
                            </TableCell>
                            <TableCell>
                              <Switch aria-label={t('pages.mfaManagement.togglePolicy', { name: policy.name })}
                                checked={policy.enabled}
                                onCheckedChange={(checked) => {
                                  updatePolicyMutation.mutate({
                                    id: policy.id,
                                    data: { enabled: checked },
                                  })
                                }}
                              />
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-1">
                                <Button variant="ghost" size="icon" onClick={() => openEditPolicy(policy)}>
                                  <Edit2 className="h-4 w-4" />
                                </Button>
                                <ConfirmAction
                                  title={t('pages.mfaManagement.policies.confirmDelete.title')}
                                  description={t('pages.mfaManagement.policies.confirmDelete.description', {
                                    name: policy.name,
                                  })}
                                  destructive
                                  confirmLabel={t('common.delete')}
                                  onConfirm={() => deletePolicyMutation.mutateAsync(policy.id)}
                                >
                                  {(open) => (
                                    <Button variant="ghost" size="icon" onClick={open}>
                                      <Trash2 className="h-4 w-4 text-red-500" />
                                    </Button>
                                  )}
                                </ConfirmAction>
                              </div>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  {policiesTotalPages > 1 && (
                    <div className="flex items-center justify-between pt-4">
                      <p className="text-sm text-muted-foreground">
                        {t('common.pagination.pageOf', { page: policyPage, pages: policiesTotalPages })}
                      </p>
                      <div className="flex gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={policyPage <= 1}
                          onClick={() => setPolicyPage((p) => p - 1)}
                        >
                          {t('common.pagination.previous')}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={policyPage >= policiesTotalPages}
                          onClick={() => setPolicyPage((p) => p + 1)}
                        >
                          {t('common.pagination.next')}
                        </Button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 3: User MFA Status */}
        <TabsContent value="users">
          <Card>
            <CardContent className="pt-6">
              {usersLoading ? (
                <div className="flex flex-col items-center justify-center py-12">
                  <LoadingSpinner size="lg" />
                  <p className="mt-4 text-sm text-muted-foreground">{t('pages.mfaManagement.users.loading')}</p>
                </div>
              ) : usersIsError ? (
                <QueryError error={usersError} resource={t('pages.mfaManagement.users.resourceName')} />
              ) : users.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                  <Users className="h-12 w-12 text-muted-foreground/40 mb-3" />
                  <p className="font-medium">{t('pages.mfaManagement.users.empty')}</p>
                  <p className="text-sm">{t('pages.mfaManagement.users.emptyHint')}</p>
                </div>
              ) : (
                <>
                  <div className="rounded-md border">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('pages.mfaManagement.users.table.username')}</TableHead>
                          <TableHead>{t('pages.mfaManagement.users.table.email')}</TableHead>
                          <TableHead className="text-center">{methodLabels.totp}</TableHead>
                          <TableHead className="text-center">{methodLabels.sms}</TableHead>
                          <TableHead className="text-center">{methodLabels.email}</TableHead>
                          <TableHead className="text-center">{methodLabels.push}</TableHead>
                          <TableHead className="text-center">{methodLabels.webauthn}</TableHead>
                          <TableHead className="text-right">{t('pages.mfaManagement.users.table.actions')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {users.map((user) => (
                          <TableRow key={user.user_id}>
                            <TableCell className="font-medium">{user.username}</TableCell>
                            <TableCell className="text-sm text-muted-foreground">{user.email}</TableCell>
                            <TableCell className="text-center">
                              {user.totp_enabled ? (
                                <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />
                              ) : (
                                <XCircle className="h-5 w-5 text-muted-foreground mx-auto" />
                              )}
                            </TableCell>
                            <TableCell className="text-center">
                              {user.sms_enabled ? (
                                <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />
                              ) : (
                                <XCircle className="h-5 w-5 text-muted-foreground mx-auto" />
                              )}
                            </TableCell>
                            <TableCell className="text-center">
                              {user.email_otp_enabled ? (
                                <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />
                              ) : (
                                <XCircle className="h-5 w-5 text-muted-foreground mx-auto" />
                              )}
                            </TableCell>
                            <TableCell className="text-center">
                              {user.push_enabled ? (
                                <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />
                              ) : (
                                <XCircle className="h-5 w-5 text-muted-foreground mx-auto" />
                              )}
                            </TableCell>
                            <TableCell className="text-center">
                              {user.webauthn_enabled ? (
                                <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />
                              ) : (
                                <XCircle className="h-5 w-5 text-muted-foreground mx-auto" />
                              )}
                            </TableCell>
                            <TableCell className="text-right">
                              {me?.id === user.user_id ? (
                                <span className="text-xs text-muted-foreground">
                                  {t('pages.mfaManagement.users.reset.selfHint')}
                                </span>
                              ) : (
                                <ConfirmAction
                                  title={t('pages.mfaManagement.users.reset.title')}
                                  description={t('pages.mfaManagement.users.reset.description', { name: user.username })}
                                  destructive
                                  confirmLabel={t('pages.mfaManagement.users.reset.confirm')}
                                  onConfirm={() => resetMFAMutation.mutateAsync(user).catch(() => undefined)}
                                >
                                  {(open) => (
                                    <Button
                                      variant="outline"
                                      size="sm"
                                      onClick={open}
                                      aria-label={t('pages.mfaManagement.users.reset.ariaLabel', { name: user.username })}
                                    >
                                      <RotateCcw className="mr-1 h-4 w-4" />
                                      {t('pages.mfaManagement.users.reset.button')}
                                    </Button>
                                  )}
                                </ConfirmAction>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  {usersTotalPages > 1 && (
                    <div className="flex items-center justify-between pt-4">
                      <p className="text-sm text-muted-foreground">
                        {t('common.pagination.pageOf', { page: userPage, pages: usersTotalPages })}
                      </p>
                      <div className="flex gap-2">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={userPage <= 1}
                          onClick={() => setUserPage((p) => p - 1)}
                        >
                          {t('common.pagination.previous')}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={userPage >= usersTotalPages}
                          onClick={() => setUserPage((p) => p + 1)}
                        >
                          {t('common.pagination.next')}
                        </Button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Create/Edit Policy Dialog */}
      <Dialog open={policyDialogOpen} onOpenChange={setPolicyDialogOpen}>
        <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {selectedPolicy
                ? t('pages.mfaManagement.dialog.editTitle')
                : t('pages.mfaManagement.dialog.createTitle')}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>{t('pages.mfaManagement.dialog.name')}</Label>
              <Input
                value={formData.name || ''}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder={t('pages.mfaManagement.dialog.namePlaceholder')}
              />
            </div>
            <div className="space-y-2">
              <Label>{t('pages.mfaManagement.dialog.description')}</Label>
              <Input
                value={formData.description || ''}
                onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                placeholder={t('pages.mfaManagement.dialog.descriptionPlaceholder')}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="mfa-management-priority">{t('pages.mfaManagement.dialog.priority')}</Label>
              <Input id="mfa-management-priority"
                type="number"
                value={formData.priority ?? 100}
                onChange={(e) => setFormData({ ...formData, priority: parseInt(e.target.value) || 0 })}
              />
            </div>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">{t('pages.mfaManagement.dialog.groups')}</legend>
              <Input
                aria-label={t('pages.mfaManagement.dialog.groupsFilter')}
                placeholder={t('pages.mfaManagement.dialog.groupsFilter')}
                value={groupFilter}
                onChange={(e) => setGroupFilter(e.target.value)}
              />
              <div className="max-h-40 space-y-1 overflow-y-auto rounded-md border p-2">
                {groupsFailed ? (
                  <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.groupsLoadFailed')}</p>
                ) : visibleGroups.length === 0 ? (
                  <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.groupsNone')}</p>
                ) : (
                  visibleGroups.map((g) => (
                    <div key={g.id} className="flex items-center space-x-2">
                      <Checkbox
                        id={`mfa-policy-group-${g.id}`}
                        checked={selectedGroups.includes(g.name)}
                        onCheckedChange={(checked) => toggleGroup(g.name, checked === true)}
                      />
                      <label htmlFor={`mfa-policy-group-${g.id}`} className="text-sm">
                        {g.name}
                      </label>
                    </div>
                  ))
                )}
              </div>
              <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.groupsHelp')}</p>
            </fieldset>
            {(['roles', 'user_types', 'vendor_org_ids', 'idp_ids', 'client_ids'] as const).map((key) => (
              <fieldset key={key} className="space-y-2">
                <legend className="text-sm font-medium">{t(`pages.mfaManagement.dialog.audience.${key}`)}</legend>
                <div className="max-h-32 space-y-1 overflow-y-auto rounded-md border p-2">
                  {audienceOptions[key].length === 0 ? (
                    <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.audienceNone')}</p>
                  ) : (
                    audienceOptions[key].map((o) => (
                      <div key={o.value} className="flex items-center space-x-2">
                        <Checkbox
                          id={`mfa-policy-${key}-${o.value}`}
                          checked={(formData.conditions?.[key] ?? []).includes(o.value)}
                          onCheckedChange={(checked) => toggleAudience(key, o.value, checked === true)}
                        />
                        <label htmlFor={`mfa-policy-${key}-${o.value}`} className="text-sm">
                          {o.label}
                        </label>
                      </div>
                    ))
                  )}
                </div>
              </fieldset>
            ))}
            <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.audienceHelp')}</p>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">{t('pages.mfaManagement.dialog.requiredMethods')}</legend>
              <div className="grid grid-cols-2 gap-3 pt-1">
                {policyMethods.map((method) => (
                  <div key={method} className="flex items-center space-x-2">
                    <Checkbox
                      id={`mfa-policy-method-${method}`}
                      checked={(formData.required_methods || []).includes(method)}
                      onCheckedChange={(checked) => toggleMethod(method, checked === true)}
                    />
                    <label htmlFor={`mfa-policy-method-${method}`} className="text-sm">
                      {methodLabels[method]}
                    </label>
                  </div>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">
                {hasMethods
                  ? t('pages.mfaManagement.dialog.requiredMethodsHelp')
                  : t('pages.mfaManagement.dialog.anyFactorHelp')}
              </p>
            </fieldset>
            <div className="space-y-2">
              <Label htmlFor="mfa-management-grace-period">{t('pages.mfaManagement.dialog.gracePeriod')}</Label>
              <Input id="mfa-management-grace-period"
                type="number"
                min={0}
                max={maxGraceHours}
                step={1}
                disabled={!hasMethods}
                aria-invalid={hasMethods && graceInvalid}
                aria-describedby="mfa-management-grace-period-help"
                value={graceHours}
                onChange={(e) => setFormData({ ...formData, grace_period_hours: Number(e.target.value) })}
              />
              <p id="mfa-management-grace-period-help" className="text-xs text-muted-foreground">
                {hasMethods && graceInvalid
                  ? t('pages.mfaManagement.dialog.gracePeriodInvalid', { max: maxGraceHours })
                  : hasMethods
                    ? t('pages.mfaManagement.dialog.gracePeriodHelp')
                    : t('pages.mfaManagement.dialog.gracePeriodNeedsMethods')}
              </p>
              {methodsChanged && hasMethods && (
                <p className="text-xs font-medium text-amber-700">
                  {t('pages.mfaManagement.dialog.methodsChangedWarning')}
                </p>
              )}
            </div>
            <p className="text-xs text-muted-foreground">{t('pages.mfaManagement.dialog.whatItDoes')}</p>
            {selectedPolicy && storesUnenforcedConditions(selectedPolicy) && (
              <p className="text-xs text-muted-foreground">
                <span className="font-medium">{t('pages.mfaManagement.policies.notEnforcedBadge')}:</span>{' '}
                {t('pages.mfaManagement.policies.notEnforcedBody')}
              </p>
            )}
            <div className="flex items-center space-x-2">
              <Switch
                id="policy-enabled"
                checked={formData.enabled ?? true}
                onCheckedChange={(checked) => setFormData({ ...formData, enabled: checked })}
              />
              <Label htmlFor="policy-enabled">{t('pages.mfaManagement.dialog.enabled')}</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPolicyDialogOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              onClick={handleSavePolicy}
              disabled={
                !formData.name ||
                (hasMethods && graceInvalid) ||
                createPolicyMutation.isPending ||
                updatePolicyMutation.isPending
              }
            >
              {createPolicyMutation.isPending || updatePolicyMutation.isPending
                ? t('pages.mfaManagement.dialog.saving')
                : selectedPolicy
                  ? t('pages.mfaManagement.dialog.update')
                  : t('pages.mfaManagement.dialog.create')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

    </div>
  )
}
