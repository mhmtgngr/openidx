import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Search, Smartphone, Tablet, Monitor, Server, CheckCircle, AlertTriangle,
  ShieldCheck, Trash2, QrCode, Copy, MoreHorizontal, Download, UserX,
} from 'lucide-react'
import { QRCodeCanvas } from 'qrcode.react'
import { agentSilentMinutes, complianceTooltip, formatCompliancePercent } from '../lib/compliance'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Badge } from '../components/ui/badge'
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow,
} from '../components/ui/table'
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from '../components/ui/dialog'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../components/ui/dropdown-menu'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '../components/ui/alert-dialog'
import { LoadingSpinner } from '../components/ui/loading-spinner'
import { QueryError } from '../components/query-error'
import { AgentChecksSection } from '../components/agent-checks-section'
import { FleetTokensSection } from '../components/fleet-tokens-section'
import { AgentUpdatesSection, updateStateLabel } from '../components/agent-updates-section'
import { RolloutAssistantSection } from '../components/rollout-assistant-section'
import { OperatorAssistantCard } from '../components/operator-assistant-card'
import { AgenticSettingsSection } from '../components/agentic-settings-section'
import { AgentTPMSection, TPMAttestationCell, type TPMAttestation } from '../components/agent-tpm-section'
import { AgentCommandsDialog } from '../components/agent-commands-dialog'
import { TunnelPolicyBadge, TunnelStatusBadge, type TunnelStatus } from '../components/tunnel-status-badge'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'

/**
 * Agent fleet management page — surface for the endpoint-agent system shipped
 * in Phases 1, 3, and 4. Distinct from /devices, which is about browser-based
 * device-trust signals; this page lists native agents (Linux / macOS /
 * Windows Go agents + Android unified agent) and exposes the operations that
 * only apply to them (approval, revocation, enrollment-QR generation).
 */

interface AgentRecord {
  agent_id: string
  device_id: string
  hostname?: string
  status: string
  quarantined?: boolean
  awaiting_reenrolment?: boolean
  compliance_status: string
  compliance_score: number
  last_seen_at: string | null
  enrolled_at: string | null
  platform?: string
  form_factor?: string
  tunnel_status?: TunnelStatus | null
  tunnel_last_seen?: string | null
  tunnel_policy_version?: string | null
  tunnel_policy_applied_at?: string | null
  tunnel_policy_state?: string | null
  last_report_at?: string | null
  live?: boolean
  // The person the device belongs to; empty for a device enrolled with a
  // fleet token that nobody has claimed by enrolling it again.
  owner_user_id?: string
  owner_username?: string
  // The server refuses the credential this device's agent holds: it is
  // reaching the server and being turned away, not offline.
  credential_refused?: boolean
  credential_refused_at?: string | null
  // The build the device last reported and its last update outcome (B8.5).
  agent_version?: string
  update_state?: { state?: string; version?: string; error?: string; at?: string } | null
  // Labels that target posture checks and filter the list (v250, v255).
  tags?: string[]
  // TPM attestation of the device key; observed only.
  tpm_attestation?: TPMAttestation
}

interface QrPayloadResponse {
  id: string
  token: string
  expires_at: string
  server_url: string
  apk_url: string
  apk_checksum: string
  qr_payload: Record<string, unknown>
  qr_payload_json: string
}

interface AgentPostureRow {
  check_type: string
  status: string
  score: number
  severity: string
  message: string
  enforced: boolean
  enforcement_action: string
  reported_at: string
  expires_at: string
}

interface AgentPosture {
  agent_id: string
  compliant: boolean
  device_trusted: boolean
  tier: string
  results: AgentPostureRow[]
}

export function AgentFleetPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [platformFilter, setPlatformFilter] = useState<string>('all')
  const [ownerFilter, setOwnerFilter] = useState<'all' | 'unclaimed' | 'refused'>('all')
  const [versionFilter, setVersionFilter] = useState<string>('all')
  const [tagFilter, setTagFilter] = useState<string>('all')
  const [tagsAgent, setTagsAgent] = useState<AgentRecord | null>(null)
  const [tagsDraft, setTagsDraft] = useState('')
  const [confirmRevoke, setConfirmRevoke] = useState<AgentRecord | null>(null)
  const [confirmReinstate, setConfirmReinstate] = useState<AgentRecord | null>(null)
  const [qrOpen, setQrOpen] = useState(false)
  const [qrData, setQrData] = useState<QrPayloadResponse | null>(null)
  const [qrDescription, setQrDescription] = useState('')
  const [qrTTLMinutes, setQrTTLMinutes] = useState(60)
  const [postureAgent, setPostureAgent] = useState<AgentRecord | null>(null)
  const [commandsAgent, setCommandsAgent] = useState<AgentRecord | null>(null)

  const { data: postureData, isLoading: postureLoading } = useQuery({
    queryKey: ['agent-posture', postureAgent?.agent_id],
    queryFn: () => api.get<AgentPosture>(`/api/v1/access/agents/${postureAgent!.agent_id}/posture`),
    enabled: !!postureAgent,
  })

  const { data: agents = [], isLoading, isError, error } = useQuery({
    queryKey: ['agent-fleet'],
    queryFn: () => api.get<AgentRecord[]>('/api/v1/access/agents'),
  })

  // The QR installs the hosted Android agent. The server answers 503 while no
  // APK is published, and then a device that scans it has nothing to install.
  const { error: apkError } = useQuery({
    queryKey: ['agent-apk-info'],
    queryFn: () => api.get('/api/v1/access/agent/apk-info'),
    enabled: qrOpen,
    retry: false,
  })
  const apkMissing =
    (apkError as { response?: { status?: number } } | null)?.response?.status === 503

  const generateQrMutation = useMutation({
    mutationFn: () =>
      api.post<QrPayloadResponse>('/api/v1/access/agent/qr', {
        // Stored against the enrollment token as a wire value, not shown.
        description: qrDescription || 'Admin-generated QR',
        ttl_minutes: qrTTLMinutes,
        // server_url + package_name + receiver_name default server-side.
      }),
    onSuccess: (data) => {
      setQrData(data)
      toast({ title: t('pages.agentFleet.toasts.qrGenerated') })
    },
    onError: () =>
      toast({ title: t('pages.agentFleet.toasts.qrFailed'), variant: 'destructive' }),
  })

  const approveMutation = useMutation({
    mutationFn: (agentId: string) =>
      api.post<{ status: string }>(`/api/v1/access/agents/${agentId}/approve`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      toast({ title: t('pages.agentFleet.toasts.approved') })
    },
    onError: () =>
      toast({ title: t('pages.agentFleet.toasts.approveFailed'), variant: 'destructive' }),
  })

  const tagsMutation = useMutation({
    mutationFn: ({ id, tags }: { id: string; tags: string[] }) =>
      api.put(`/api/v1/access/agents/${id}/tags`, { tags }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      setTagsAgent(null)
      toast({ title: t('pages.agentFleet.toasts.tagsSaved') })
    },
    onError: () => toast({ title: t('pages.agentFleet.toasts.tagsFailed'), variant: 'destructive' }),
  })

  const revokeMutation = useMutation({
    mutationFn: (agentId: string) =>
      api.delete<{ status: string }>(`/api/v1/access/agents/${agentId}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      setConfirmRevoke(null)
      toast({ title: t('pages.agentFleet.toasts.revoked') })
    },
    onError: () =>
      toast({ title: t('pages.agentFleet.toasts.revokeFailed'), variant: 'destructive' }),
  })

  const reinstateMutation = useMutation({
    mutationFn: (agentId: string) =>
      api.post<{ status: string; warning?: string }>(`/api/v1/access/agents/${agentId}/reinstate`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      toast({ title: t('pages.agentFleet.toasts.quarantineLifted') })
    },
    onError: () =>
      toast({ title: t('pages.agentFleet.toasts.quarantineLiftFailed'), variant: 'destructive' }),
  })

  // Lifting a revoke. The server asks for a fresh second factor (the api
  // client opens the step-up dialog) and refuses while the old network
  // identity cannot be removed.
  const reinstateRevokedMutation = useMutation({
    mutationFn: (agentId: string) =>
      api.post<{ device_key_required?: boolean }>(`/api/v1/access/agents/${agentId}/reinstate`),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      toast({
        title: t('pages.agentFleet.reinstate.done'),
        description: t(data?.device_key_required ? 'pages.agentFleet.reinstate.doneKey' : 'pages.agentFleet.reinstate.doneNoKey'),
      })
    },
    onError: (err: unknown) => {
      const code = (err as { response?: { data?: { code?: string } } })?.response?.data?.code
      toast({
        title: t('pages.agentFleet.reinstate.failed'),
        description: code === 'reinstate_identity_not_removed' ? t('pages.agentFleet.reinstate.identityKept') : undefined,
        variant: 'destructive',
      })
    },
  })

  const retireMutation = useMutation({
    mutationFn: (agentId: string) => api.post(`/api/v1/access/agents/${agentId}/retire`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['agent-fleet'] })
      toast({ title: t('pages.agentFleet.reinstate.retired'), description: t('pages.agentFleet.reinstate.retiredDesc') })
    },
    onError: () => toast({ title: t('pages.agentFleet.reinstate.retireFailed'), variant: 'destructive' }),
  })

  const filtered = agents.filter((a) => {
    const q = search.toLowerCase()
    const matchesSearch =
      a.agent_id.toLowerCase().includes(q) ||
      a.device_id.toLowerCase().includes(q) ||
      (a.hostname?.toLowerCase().includes(q) ?? false) ||
      (a.owner_username?.toLowerCase().includes(q) ?? false)
    const matchesPlatform = platformFilter === 'all' || a.platform === platformFilter
    const matchesOwner =
      ownerFilter === 'all' ||
      (ownerFilter === 'unclaimed' && isUnclaimed(a)) ||
      (ownerFilter === 'refused' && !!a.credential_refused)
    const matchesVersion = versionFilter === 'all' || (a.agent_version || '') === versionFilter
    const matchesTag = tagFilter === 'all' || (a.tags ?? []).includes(tagFilter)
    return matchesSearch && matchesPlatform && matchesOwner && matchesVersion && matchesTag
  })
  const allTags = Array.from(new Set(agents.flatMap((a) => a.tags ?? []))).sort()
  const versions = Array.from(new Set(agents.map((a) => a.agent_version || '').filter(Boolean))).sort()

  const counts = {
    total: agents.length,
    active: agents.filter((a) => a.status === 'active').length,
    pending: agents.filter((a) => a.status === 'pending').length,
    nonCompliant: agents.filter((a) => a.compliance_status === 'non_compliant').length,
    attention: agents.filter((a) => isUnclaimed(a) || a.credential_refused).length,
  }

  function openQrDialog() {
    setQrData(null)
    setQrDescription('')
    setQrTTLMinutes(60)
    setQrOpen(true)
  }

  function copyToClipboard(text: string) {
    navigator.clipboard.writeText(text)
    toast({ title: t('pages.agentFleet.toasts.copied') })
  }

  return (
    <div className="space-y-6 p-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">{t('pages.agentFleet.title')}</h1>
          <p className="text-muted-foreground">{t('pages.agentFleet.subtitle')}</p>
        </div>
        <Button onClick={openQrDialog}>
          <QrCode className="mr-2 h-4 w-4" />
          {t('pages.agentFleet.generateQr')}
        </Button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
        <SummaryCard label={t('pages.agentFleet.summary.total')} value={counts.total} icon={<Smartphone className="h-5 w-5" />} />
        <SummaryCard label={t('pages.agentFleet.summary.active')} value={counts.active} icon={<CheckCircle className="h-5 w-5 text-green-600" />} />
        <SummaryCard label={t('pages.agentFleet.summary.pending')} value={counts.pending} icon={<AlertTriangle className="h-5 w-5 text-amber-600" />} />
        <SummaryCard label={t('pages.agentFleet.summary.nonCompliant')} value={counts.nonCompliant} icon={<ShieldCheck className="h-5 w-5 text-red-600" />} />
        <SummaryCard label={t('pages.agentFleet.summary.attention')} value={counts.attention} icon={<UserX className="h-5 w-5 text-amber-600" />} />
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
          <CardTitle>{t('pages.agentFleet.listHeading')}</CardTitle>
          <div className="flex items-center gap-2">
            <select
              aria-label={t('pages.agentFleet.platformFilterLabel')}
              value={platformFilter}
              onChange={(e) => setPlatformFilter(e.target.value)}
              className="h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              <option value="all">{t('pages.agentFleet.allPlatforms')}</option>
              {/* Platform names are product names, so the options stay raw. */}
              <option value="linux">Linux</option>
              <option value="macos">macOS</option>
              <option value="windows">Windows</option>
              <option value="android">Android</option>
              <option value="ios">iOS</option>
            </select>
            <select
              aria-label={t('pages.agentFleet.ownerFilterLabel')}
              value={ownerFilter}
              onChange={(e) => setOwnerFilter(e.target.value as 'all' | 'unclaimed' | 'refused')}
              className="h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              <option value="all">{t('pages.agentFleet.ownerFilterAll')}</option>
              <option value="unclaimed">{t('pages.agentFleet.ownerFilterUnclaimed')}</option>
              <option value="refused">{t('pages.agentFleet.ownerFilterRefused')}</option>
            </select>
            <select
              aria-label={t('pages.agentFleet.versionFilterLabel')}
              value={versionFilter}
              onChange={(e) => setVersionFilter(e.target.value)}
              className="h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              <option value="all">{t('pages.agentFleet.allVersions')}</option>
              {versions.map((v) => (
                <option key={v} value={v}>{v}</option>
              ))}
            </select>
            <select
              aria-label={t('pages.agentFleet.tagFilterLabel')}
              value={tagFilter}
              onChange={(e) => setTagFilter(e.target.value)}
              className="h-9 rounded-md border border-input bg-background px-3 text-sm"
            >
              <option value="all">{t('pages.agentFleet.allTags')}</option>
              {allTags.map((tag) => (
                <option key={tag} value={tag}>#{tag}</option>
              ))}
            </select>
            <div className="relative">
              <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder={t('pages.agentFleet.searchPlaceholder')}
                className="pl-8 w-64"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="py-12 flex justify-center"><LoadingSpinner /></div>
          ) : isError ? (
            <QueryError error={error} resource={t('pages.agentFleet.resource')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('pages.agentFleet.colAgent')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colOwner')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colPlatform')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colVersion')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colStatus')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colCompliance')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colTunnel')}</TableHead>
                  <TableHead>{t('pages.agentFleet.tpm.column')}</TableHead>
                  <TableHead>{t('pages.agentFleet.colLastSeen')}</TableHead>
                  <TableHead className="w-12" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((agent) => (
                  <TableRow key={agent.agent_id}>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <PlatformIcon platform={agent.platform} formFactor={agent.form_factor} />
                        <div>
                          <div className="font-medium">{agent.hostname || agent.agent_id}</div>
                          <div className="text-xs text-muted-foreground">
                            {agent.hostname ? agent.agent_id : agent.device_id}
                          </div>
                          {(agent.tags ?? []).length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {(agent.tags ?? []).map((tag) => (
                                <Badge key={tag} variant="secondary" className="text-xs">#{tag}</Badge>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <OwnerCell agent={agent} />
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline">
                        {agent.platform
                          ? `${agent.platform}${agent.form_factor ? ` · ${agent.form_factor}` : ''}`
                          : t('pages.agentFleet.unknownPlatform')}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <VersionCell agent={agent} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={agent.status} />
                      {agent.quarantined && (
                        <Badge variant="destructive" className="ml-1">{t('pages.agentFleet.quarantined')}</Badge>
                      )}
                      {agent.awaiting_reenrolment && (
                        <Badge variant="secondary" className="ml-1">{t('pages.agentFleet.awaitingReenrolment')}</Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        <ComplianceBadge status={agent.compliance_status} score={agent.compliance_score} lastReportAt={agent.last_seen_at} />
                        {agent.credential_refused ? (
                          <CredentialRefusedBadge at={agent.credential_refused_at} />
                        ) : (
                          <OfflineBadge live={agent.live} lastReportAt={agent.last_report_at} />
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1">
                        <TunnelStatusBadge status={agent.tunnel_status} lastSeen={agent.tunnel_last_seen} />
                        <TunnelPolicyBadge
                          state={agent.tunnel_policy_state}
                          version={agent.tunnel_policy_version}
                          appliedAt={agent.tunnel_policy_applied_at}
                        />
                      </div>
                    </TableCell>
                    <TableCell>
                      <TPMAttestationCell attestation={agent.tpm_attestation} />
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {agent.last_seen_at ? new Date(agent.last_seen_at).toLocaleString() : '—'}
                    </TableCell>
                    <TableCell>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon"><MoreHorizontal className="h-4 w-4" /></Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          {agent.status === 'pending' && !agent.awaiting_reenrolment && (
                            <DropdownMenuItem onSelect={() => approveMutation.mutate(agent.agent_id)}>
                              {t('pages.agentFleet.approveAgent')}
                            </DropdownMenuItem>
                          )}
                          {agent.quarantined && (
                            <DropdownMenuItem onSelect={() => reinstateMutation.mutate(agent.agent_id)}>
                              {t('pages.agentFleet.liftQuarantine')}
                            </DropdownMenuItem>
                          )}
                          {agent.status === 'revoked' && (
                            <DropdownMenuItem onSelect={() => setConfirmReinstate(agent)}>
                              {t('pages.agentFleet.reinstate.menu')}
                            </DropdownMenuItem>
                          )}
                          {agent.awaiting_reenrolment && (
                            <DropdownMenuItem onSelect={() => setConfirmReinstate(agent)}>
                              {t('pages.agentFleet.reinstate.retireMenu')}
                            </DropdownMenuItem>
                          )}
                          <DropdownMenuItem onSelect={() => setPostureAgent(agent)}>
                            {t('pages.agentFleet.viewPosture')}
                          </DropdownMenuItem>
                          {agent.status !== 'revoked' && agent.status !== 'retired' && (
                            <DropdownMenuItem onSelect={() => setCommandsAgent(agent)}>
                              {t('pages.agentFleet.actions')}
                            </DropdownMenuItem>
                          )}
                          <DropdownMenuItem onSelect={() => { setTagsAgent(agent); setTagsDraft((agent.tags ?? []).join(', ')) }}>
                            {t('pages.agentFleet.editTags')}
                          </DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => copyToClipboard(agent.agent_id)}>
                            <Copy className="mr-2 h-4 w-4" /> {t('pages.agentFleet.copyAgentId')}
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            className="text-destructive"
                            onSelect={() => setConfirmRevoke(agent)}
                          >
                            <Trash2 className="mr-2 h-4 w-4" /> {t('pages.agentFleet.revoke')}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))}
                {filtered.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={10} className="text-center py-8 text-muted-foreground">
                      {t('pages.agentFleet.empty')}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Dialog open={!!tagsAgent} onOpenChange={(o) => { if (!o) setTagsAgent(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('pages.agentFleet.tagsTitle', { device: tagsAgent?.hostname || tagsAgent?.agent_id || '' })}</DialogTitle>
          </DialogHeader>
          <label htmlFor="agent-tags-input" className="text-sm font-medium">{t('pages.agentFleet.tagsLabel')}</label>
          <Input id="agent-tags-input" value={tagsDraft} placeholder="finance, kiosk" onChange={(e) => setTagsDraft(e.target.value)} />
          <p className="text-xs text-muted-foreground">{t('pages.agentFleet.tagsHint')}</p>
          <DialogFooter>
            <Button
              disabled={tagsMutation.isPending}
              onClick={() => tagsAgent && tagsMutation.mutate({
                id: tagsAgent.agent_id,
                tags: tagsDraft.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean),
              })}
            >
              {t('pages.agentFleet.tagsSave')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AgentCommandsDialog
        agentId={commandsAgent?.agent_id ?? null}
        label={commandsAgent?.hostname || commandsAgent?.agent_id || ''}
        open={!!commandsAgent}
        onOpenChange={(o) => { if (!o) setCommandsAgent(null) }}
      />

      {/* The update ring: channel, pin, rollout, pause. */}
      <AgentUpdatesSection />

      {/* The TPM manufacturers trusted for device attestation. */}
      <AgentTPMSection />

      <OperatorAssistantCard />

      <RolloutAssistantSection />

      {/* Fleet enrollment tokens and the one-time Deploy panel. */}
      <FleetTokensSection />

      <AgenticSettingsSection />

      {/* What the enrolled agents are told to check. */}
      <AgentChecksSection />

      {/* QR generator dialog */}
      <Dialog open={qrOpen} onOpenChange={setQrOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('pages.agentFleet.qr.title')}</DialogTitle>
          </DialogHeader>
          {!qrData ? (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">{t('pages.agentFleet.qr.intro')}</p>
              {apkMissing && (
                <p role="alert" className="text-sm text-destructive">{t('pages.agentFleet.qr.apkMissing')}</p>
              )}
              <div>
                <label className="text-sm font-medium">{t('pages.agentFleet.qr.description')}</label>
                <Input
                  placeholder={t('pages.agentFleet.qr.descriptionPlaceholder')}
                  value={qrDescription}
                  onChange={(e) => setQrDescription(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="agent-fleet-expires-in" className="text-sm font-medium">{t('pages.agentFleet.qr.expiresIn')}</label>
                <Input id="agent-fleet-expires-in"
                  type="number"
                  min={1}
                  max={1440}
                  value={qrTTLMinutes}
                  onChange={(e) => setQrTTLMinutes(parseInt(e.target.value, 10) || 60)}
                />
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setQrOpen(false)}>
                  {t('common.cancel')}
                </Button>
                <Button
                  onClick={() => generateQrMutation.mutate()}
                  disabled={generateQrMutation.isPending || apkMissing}
                >
                  {generateQrMutation.isPending
                    ? t('pages.agentFleet.qr.generating')
                    : t('pages.agentFleet.qr.generate')}
                </Button>
              </DialogFooter>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex justify-center bg-background p-4 rounded">
                <QRCodeCanvas value={qrData.qr_payload_json} size={280} level="M" includeMargin />
              </div>
              <div className="grid grid-cols-2 gap-3 text-sm">
                <div>
                  <div className="text-muted-foreground">{t('pages.agentFleet.qr.token')}</div>
                  <div className="flex items-center gap-1 font-mono text-xs">
                    <span className="truncate">{qrData.token}</span>
                    <Button variant="ghost" size="icon" onClick={() => copyToClipboard(qrData.token)}>
                      <Copy className="h-3 w-3" />
                    </Button>
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground">{t('pages.agentFleet.qr.expires')}</div>
                  <div>{new Date(qrData.expires_at).toLocaleString()}</div>
                </div>
                <div className="col-span-2">
                  <div className="text-muted-foreground">{t('pages.agentFleet.qr.apk')}</div>
                  <a
                    href={qrData.apk_url}
                    className="inline-flex items-center gap-1 text-primary hover:underline"
                    download
                  >
                    <Download className="h-4 w-4" />{' '}
                    {t('pages.agentFleet.qr.downloadApk', {
                      checksum: qrData.apk_checksum
                        ? qrData.apk_checksum.slice(0, 12) + '…'
                        : t('pages.agentFleet.qr.noChecksum'),
                    })}
                  </a>
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => copyToClipboard(qrData.qr_payload_json)}>
                  {t('pages.agentFleet.qr.copyJson')}
                </Button>
                <Button onClick={() => setQrOpen(false)}>{t('pages.agentFleet.qr.done')}</Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Posture & tier detail dialog */}
      <Dialog open={!!postureAgent} onOpenChange={(open) => !open && setPostureAgent(null)}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t('pages.agentFleet.posture.title')}</DialogTitle>
          </DialogHeader>
          {postureLoading ? (
            <div className="py-8 text-center text-muted-foreground">
              {t('pages.agentFleet.posture.loading')}
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Badge variant={postureData?.compliant ? 'default' : 'destructive'}>
                  {postureData?.compliant
                    ? t('pages.agentFleet.posture.compliant')
                    : t('pages.agentFleet.posture.nonCompliant')}
                </Badge>
                {/* `device-trusted` names the Ziti role attribute, so it stays raw. */}
                <Badge variant={postureData?.device_trusted ? 'default' : 'outline'}>
                  {postureData?.device_trusted
                    ? t('pages.agentFleet.posture.tier2')
                    : t('pages.agentFleet.posture.tier1')}
                </Badge>
                <span className="text-muted-foreground font-mono text-xs">{postureAgent?.agent_id}</span>
              </div>
              {!postureData?.device_trusted && (
                <p className="text-xs text-muted-foreground">
                  {t('pages.agentFleet.posture.tierHint')}
                </p>
              )}
              <div className="rounded-md border divide-y">
                {(postureData?.results ?? []).map((r) => (
                  <div key={r.check_type} className="flex items-start gap-3 p-3 text-sm">
                    <span>
                      {r.status === 'pass' ? '🟢' : r.status === 'fail' ? '🔴' : '⚪'}
                    </span>
                    <div className="flex-1">
                      <div className="font-medium">
                        {r.check_type}
                        <Badge variant="outline" className="ml-2 text-xs">{r.severity}</Badge>
                        {r.enforced && r.enforcement_action !== 'none' && (
                          <Badge variant="destructive" className="ml-1 text-xs">{r.enforcement_action}</Badge>
                        )}
                      </div>
                      {r.message && <div className="text-xs text-muted-foreground mt-0.5">{r.message}</div>}
                      <div className="text-xs text-muted-foreground mt-0.5">
                        {t('pages.agentFleet.posture.reported', {
                          when: r.reported_at ? new Date(r.reported_at).toLocaleString() : '—',
                        })}
                      </div>
                    </div>
                  </div>
                ))}
                {(postureData?.results ?? []).length === 0 && (
                  <div className="p-6 text-center text-muted-foreground text-sm">
                    {t('pages.agentFleet.posture.empty')}
                  </div>
                )}
              </div>
              <DialogFooter>
                <Button onClick={() => setPostureAgent(null)}>{t('common.close')}</Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!confirmRevoke} onOpenChange={(open) => !open && setConfirmRevoke(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('pages.agentFleet.revokeDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('pages.agentFleet.revokeDialog.desc', {
                agentId: confirmRevoke?.agent_id ?? '',
              })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => confirmRevoke && revokeMutation.mutate(confirmRevoke.agent_id)}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('pages.agentFleet.revokeDialog.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={!!confirmReinstate} onOpenChange={(open) => !open && setConfirmReinstate(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t(confirmReinstate?.awaiting_reenrolment ? 'pages.agentFleet.reinstate.retireTitle' : 'pages.agentFleet.reinstate.title')}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(confirmReinstate?.awaiting_reenrolment ? 'pages.agentFleet.reinstate.retireDesc' : 'pages.agentFleet.reinstate.desc', { agentId: confirmReinstate?.agent_id ?? '' })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => confirmReinstate && retireMutation.mutate(confirmReinstate.agent_id)}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('pages.agentFleet.reinstate.retire')}
            </AlertDialogAction>
            {confirmReinstate?.status === 'revoked' && (
              <AlertDialogAction onClick={() => reinstateRevokedMutation.mutate(confirmReinstate.agent_id)}>
                {t('pages.agentFleet.reinstate.confirm')}
              </AlertDialogAction>
            )}
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function SummaryCard({ label, value, icon }: { label: string; value: number; icon: React.ReactNode }) {
  return (
    <Card>
      <CardContent className="pt-6 flex items-center justify-between">
        <div>
          <div className="text-sm text-muted-foreground">{label}</div>
          <div className="text-2xl font-semibold">{value}</div>
        </div>
        {icon}
      </CardContent>
    </Card>
  )
}

function PlatformIcon({ platform, formFactor }: { platform?: string; formFactor?: string }) {
  const cls = 'h-4 w-4 text-muted-foreground'
  if (platform === 'android' || platform === 'ios') {
    return formFactor === 'tablet' ? <Tablet className={cls} /> : <Smartphone className={cls} />
  }
  if (platform === 'linux' && formFactor === 'server') return <Server className={cls} />
  return <Monitor className={cls} />
}

/**
 * `non_compliant` -> `non compliant`, so an agent lifecycle or compliance
 * value the catalog has not seen yet still reads as words, not as a wire
 * enum. Both badges are components rather than helpers so the label
 * re-resolves when the operator switches language.
 */
function prettifyStatus(status: string): string {
  return status.replace(/_/g, ' ')
}

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation()
  const variant = status === 'active' ? 'success'
    : status === 'pending' ? 'warning'
    : status === 'revoked' ? 'destructive' : 'secondary'
  return (
    <Badge variant={variant as any}>
      {t(`pages.agentFleet.statuses.${status}`, { defaultValue: prettifyStatus(status) })}
    </Badge>
  )
}

// isUnclaimed is a device nobody owns: enrolled with a fleet token and never
// enrolled again from a person's session. A revoked one is not listed as
// unclaimed; there is nothing left to claim.
function isUnclaimed(a: AgentRecord): boolean {
  return !a.owner_user_id && a.status !== 'revoked'
}

// OwnerCell names the device's owner, or says nobody has claimed it and how
// that changes: the person using it enrolls it again from My Devices.
function VersionCell({ agent }: { agent: AgentRecord }) {
  const { t } = useTranslation()
  const state = updateStateLabel(agent.update_state)
  return (
    <div className="flex flex-wrap items-center gap-1">
      <span className="text-sm">{agent.agent_version || '—'}</span>
      {state === 'failed' && (
        <Badge variant="destructive" title={agent.update_state?.error || ''}>
          {t('pages.agentFleet.updateFailed', { version: agent.update_state?.version || '' })}
        </Badge>
      )}
      {state === 'applying' && (
        <Badge variant="outline">{t('pages.agentFleet.updateApplying', { version: agent.update_state?.version || '' })}</Badge>
      )}
      {state === 'available' && (
        <Badge variant="outline" title={agent.update_state?.error || ''}>
          {t('pages.agentFleet.updateAvailable', { version: agent.update_state?.version || '' })}
        </Badge>
      )}
      {state === 'held' && <Badge variant="outline">{t('pages.agentFleet.updateHeld')}</Badge>}
    </div>
  )
}

function OwnerCell({ agent }: { agent: AgentRecord }) {
  const { t } = useTranslation()
  if (agent.owner_username) {
    return <span className="text-sm">{agent.owner_username}</span>
  }
  if (!isUnclaimed(agent)) return <span className="text-muted-foreground">—</span>
  return (
    <Badge variant="warning" title={t('pages.agentFleet.unclaimedHint')}>
      {t('pages.agentFleet.unclaimed')}
    </Badge>
  )
}

// CredentialRefusedBadge marks a device whose agent's credential the server
// refuses. It replaces "Offline": the device is reaching the server and being
// turned away, and enrolling it again fixes it.
function CredentialRefusedBadge({ at }: { at?: string | null }) {
  const { t } = useTranslation()
  return (
    <Badge
      variant="destructive"
      title={t('pages.agentFleet.credentialRefusedHint', {
        when: at ? new Date(at).toLocaleString() : '—',
      })}
    >
      {t('pages.agentFleet.credentialRefused')}
    </Badge>
  )
}

// OfflineBadge marks a device whose agent has stopped reporting for longer
// than the server's liveness timeout: it is not trusted until it reports.
function OfflineBadge({ live, lastReportAt }: { live?: boolean; lastReportAt?: string | null }) {
  const { t } = useTranslation()
  const minutes = agentSilentMinutes(live, lastReportAt)
  if (minutes === null) return null
  return (
    <Badge variant="destructive" title={t('compliance.offlineHint')}>
      {minutes < 0 ? t('compliance.offlineNever') : t('compliance.offline', { minutes })}
    </Badge>
  )
}

function ComplianceBadge({ status, score, lastReportAt }: { status: string; score: number; lastReportAt?: string | null }) {
  const { t } = useTranslation()
  const variant = status === 'compliant' ? 'success'
    : status === 'grace_period' ? 'warning'
    : status === 'non_compliant' ? 'destructive' : 'secondary'
  return (
    <div className="flex items-center gap-2" title={complianceTooltip(status, lastReportAt)}>
      <Badge variant={variant as any}>
        {t(`pages.agentFleet.complianceStatuses.${status}`, {
          defaultValue: prettifyStatus(status),
        })}
      </Badge>
      <span className="text-xs text-muted-foreground">{formatCompliancePercent(status, score)}</span>
    </div>
  )
}
