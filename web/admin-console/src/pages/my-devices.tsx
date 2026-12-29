import { useState } from 'react'
import { agentSilentMinutes, complianceTooltip, formatCompliancePercent } from '../lib/compliance'
import { useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Smartphone, Monitor, Tablet, Shield, ShieldCheck, ShieldX, Trash2, Edit, Plus, MoreHorizontal, Network, Download, Wifi, WifiOff } from 'lucide-react'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../components/ui/card'
import { Badge } from '../components/ui/badge'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '../components/ui/dialog'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '../components/ui/alert-dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../components/ui/dropdown-menu'
import { Label } from '../components/ui/label'
import { Textarea } from '../components/ui/textarea'
import { LoadingSpinner } from '../components/ui/loading-spinner'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'
import { QueryError } from '../components/query-error'
import { WhyCantIConnect } from '../components/why-cant-i-connect'

interface MyZitiIdentity {
  linked: boolean
  ziti_id?: string
  name?: string
  enrolled?: boolean
  attributes?: string[]
  enrollment_jwt?: string
}

interface Device {
  id: string
  user_id: string
  fingerprint: string
  name: string
  device_type: string
  ip_address: string
  user_agent?: string
  location?: string
  trusted: boolean
  trust_requested?: boolean
  last_seen_at?: string
  created_at: string
}

interface DevicePostureSummary {
  check_type: string
  status: string
  severity: string
}

interface CorrelatedDevice {
  source: 'linked' | 'iam' | 'ziti'
  iam?: { name: string; trusted: boolean; device_type: string }
  ziti?: {
    agent_id: string
    status: string
    platform?: string
    compliance_status: string
    compliance_score: number
    posture: DevicePostureSummary[]
    last_report_at?: string | null
    live?: boolean
    credential_refused?: boolean
  }
}

// OfflineBadge marks an agent that has stopped reporting for longer than the
// server's liveness timeout: the device is not trusted until it reports again,
// and the person should see that here rather than find out at a closed door.
function OfflineBadge({ live, lastReportAt }: { live?: boolean; lastReportAt?: string | null }) {
  const { t } = useTranslation()
  const minutes = agentSilentMinutes(live, lastReportAt)
  if (minutes === null) return null
  return (
    <Badge variant="destructive" className="text-xs" title={t('compliance.offlineHint')}>
      {minutes < 0 ? t('compliance.offlineNever') : t('compliance.offline', { minutes })}
    </Badge>
  )
}

export function MyDevicesPage() {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [editDialog, setEditDialog] = useState(false)
  const [trustDialog, setTrustDialog] = useState(false)
  const [deleteDialog, setDeleteDialog] = useState(false)
  const [registerDialog, setRegisterDialog] = useState(false)
  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null)
  const [editName, setEditName] = useState('')
  const [trustJustification, setTrustJustification] = useState('')
  const [newDeviceName, setNewDeviceName] = useState('')

  // Fetch devices
  const { data: devicesData, isLoading, isError, error } = useQuery({
    queryKey: ['my-devices'],
    queryFn: async () => {
      const data = await api.get<{ devices: Device[] }>('/api/v1/identity/portal/devices')
      return data.devices
    }
  })

  const devices = devicesData || []

  // Correlated endpoint agents (Ziti compliance/posture) for the current user.
  const { data: correlatedData } = useQuery({
    queryKey: ['my-correlated-devices'],
    queryFn: () => api.get<{ devices: CorrelatedDevice[] }>('/api/v1/access/my-devices'),
  })
  const endpointAgents = (correlatedData?.devices || []).filter(d => d.ziti)

  // Register device mutation
  const registerMutation = useMutation({
    mutationFn: async (data: { name: string }) => {
      return api.post('/api/v1/identity/portal/devices', data)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['my-devices'] })
      toast({ title: t('pages.myDevices.toasts.registered'), description: t('pages.myDevices.toasts.registeredDesc') })
      setRegisterDialog(false)
      setNewDeviceName('')
    },
    onError: () => {
      toast({ title: t('common.error'), description: t('pages.myDevices.toasts.registerFailed'), variant: 'destructive' })
    }
  })

  // Update device mutation
  const updateMutation = useMutation({
    mutationFn: async ({ id, name }: { id: string; name: string }) => {
      return api.put(`/api/v1/identity/portal/devices/${id}`, { name })
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['my-devices'] })
      toast({ title: t('pages.myDevices.toasts.updated'), description: t('pages.myDevices.toasts.updatedDesc') })
      setEditDialog(false)
    },
    onError: () => {
      toast({ title: t('common.error'), description: t('pages.myDevices.toasts.updateFailed'), variant: 'destructive' })
    }
  })

  // Delete device mutation
  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      return api.delete(`/api/v1/identity/portal/devices/${id}`)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['my-devices'] })
      toast({ title: t('pages.myDevices.toasts.removed'), description: t('pages.myDevices.toasts.removedDesc') })
      setDeleteDialog(false)
    },
    onError: () => {
      toast({ title: t('common.error'), description: t('pages.myDevices.toasts.removeFailed'), variant: 'destructive' })
    }
  })

  // Revoke one of my own agents: what an administrator's revoke does.
  const [revokeAgentId, setRevokeAgentId] = useState<string | null>(null)
  const revokeMutation = useMutation({
    mutationFn: (agentId: string) => api.post<{ warnings?: string[] }>(`/api/v1/access/my-devices/${agentId}/revoke`),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['my-correlated-devices'] })
      queryClient.invalidateQueries({ queryKey: ['my-devices'] })
      toast(data?.warnings?.length
        ? { title: t('pages.myDevices.toasts.revoked'), description: t('pages.myDevices.toasts.revokedPartly'), variant: 'destructive' }
        : { title: t('pages.myDevices.toasts.revoked'), description: t('pages.myDevices.toasts.revokedDesc') })
    },
    onError: () => {
      toast({ title: t('common.error'), description: t('pages.myDevices.toasts.revokeFailed'), variant: 'destructive' })
    }
  })

  // Request trust mutation
  const trustMutation = useMutation({
    mutationFn: async ({ id, justification }: { id: string; justification: string }) => {
      return api.post<{ status?: string }>(`/api/v1/identity/portal/devices/${id}/trust`, { justification })
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['my-devices'] })
      toast(data?.status === 'approved'
        ? { title: t('pages.myDevices.toasts.trustApproved') }
        : { title: t('pages.myDevices.toasts.trustRequested'), description: t('pages.myDevices.toasts.trustRequestedDesc') })
      setTrustDialog(false)
      setTrustJustification('')
    },
    onError: () => {
      toast({ title: t('common.error'), description: t('pages.myDevices.toasts.trustFailed'), variant: 'destructive' })
    }
  })

  const handleEdit = (device: Device) => {
    setSelectedDevice(device)
    setEditName(device.name)
    setEditDialog(true)
  }

  const handleTrust = (device: Device) => {
    setSelectedDevice(device)
    setTrustJustification('')
    setTrustDialog(true)
  }

  const handleDelete = (device: Device) => {
    setSelectedDevice(device)
    setDeleteDialog(true)
  }

  const getDeviceIcon = (type: string) => {
    switch (type) {
      case 'mobile':
        return <Smartphone className="h-8 w-8" />
      case 'tablet':
        return <Tablet className="h-8 w-8" />
      default:
        return <Monitor className="h-8 w-8" />
    }
  }

  const formatDate = (dateString?: string) => {
    if (!dateString) return t('pages.myDevices.list.never')
    return new Date(dateString).toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    })
  }

  // Fetch Ziti identity for the current user
  const { data: zitiIdentity } = useQuery({
    queryKey: ['my-ziti-identity'],
    queryFn: () => api.get<MyZitiIdentity>('/api/v1/access/ziti/sync/my-identity'),
  })

  const navigate = useNavigate()

  // Summary stats
  const trustedCount = devices.filter(d => d.trusted).length
  const untrustedCount = devices.filter(d => !d.trusted).length

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t('nav.items.myDevices')}</h1>
          <p className="text-muted-foreground">
            {t('pages.myDevices.subtitle')}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {/* Always-visible entry point to the enrollment wizard (QR + code for a
              phone / other device). Previously /add-device was only reachable via
              a deeply-conditional "Set up network access" button, so users had no
              way to enroll a mobile device from the console. */}
          <Button variant="outline" onClick={() => navigate('/add-device')}>
            <Smartphone className="h-4 w-4 mr-2" />
            {t('pages.myDevices.addDevice')}
          </Button>
          <Button onClick={() => setRegisterDialog(true)}>
            <Plus className="h-4 w-4 mr-2" />
            {t('pages.myDevices.registerThis')}
          </Button>
        </div>
      </div>

      {/* Network access status — plain language. The underlying overlay identity
          is an implementation detail; users care whether this device can reach
          internal systems directly, and what to do if it can't.
          Both tints below need a dark variant: without one they composite to
          mid-grey over the dark background, and the muted line inside this
          card measured 2.19:1 there. */}
      {zitiIdentity && (
        <Card
          className={
            zitiIdentity.linked
              ? 'border-green-200 bg-green-50/30 dark:border-green-800 dark:bg-green-950/20'
              : 'border-amber-200 bg-amber-50/30 dark:border-amber-800 dark:bg-amber-950/20'
          }
        >
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <Network className="h-5 w-5 text-primary" />
              {t('pages.myDevices.network.title')}
            </CardTitle>
            <CardDescription>
              {!zitiIdentity.linked
                ? t('pages.myDevices.network.notLinked')
                : zitiIdentity.enrolled
                  ? t('pages.myDevices.network.enrolledDesc')
                  : t('pages.myDevices.network.optional')}
            </CardDescription>
          </CardHeader>
          {zitiIdentity.linked && (
            <CardContent>
              <div className="flex flex-wrap items-center gap-4 text-sm">
                <Badge variant={zitiIdentity.enrolled ? 'default' : 'secondary'}>
                  {zitiIdentity.enrolled ? t('pages.myDevices.network.activeBadge') : t('pages.myDevices.network.notSetUpBadge')}
                </Badge>
              </div>

              {/* Guided setup, only for the minority of cases that need it. The
                  raw token stays collapsed under "Advanced" so it is available
                  for support without being the first thing a user sees. */}
              {!zitiIdentity.enrolled && (
                <div className="mt-4">
                  <Button size="sm" onClick={() => navigate('/add-device')}>
                    <Download className="h-3.5 w-3.5 mr-1.5" /> {t('pages.myDevices.network.setup')}
                  </Button>
                  <p className="text-xs text-muted-foreground mt-1">
                    {t('pages.myDevices.network.setupHint')}
                  </p>
                </div>
              )}
            </CardContent>
          )}
        </Card>
      )}

      <WhyCantIConnect />

      {/* Devices set up for direct access, with their live security posture. */}
      {endpointAgents.length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <Network className="h-4 w-4 text-green-600" />{t('pages.myDevices.agents.title')}
            </CardTitle>
            <CardDescription>
              {t('pages.myDevices.agents.hint')}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {endpointAgents.map((d, i) => {
              const z = d.ziti!
              const failing = (z.posture || []).filter(p => p.status !== 'pass')
              const compliant = z.compliance_status === 'compliant'
              return (
                <div key={i} className="flex items-start justify-between gap-3 p-3 rounded-lg bg-muted/40">
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-medium truncate">{d.iam?.name || z.agent_id}</span>
                      {z.platform && <Badge variant="secondary" className="text-xs">{z.platform}</Badge>}
                      {z.credential_refused ? (
                        <Badge variant="destructive" className="text-xs" title={t('pages.myDevices.agents.credentialRefusedHint')}>
                          {t('pages.myDevices.agents.credentialRefused')}
                        </Badge>
                      ) : (
                        <OfflineBadge live={z.live} lastReportAt={z.last_report_at} />
                      )}
                      <Badge variant="outline" className={`text-xs ${compliant
                        ? 'bg-green-50 text-green-700 border-green-200'
                        : z.compliance_status === 'non_compliant'
                          ? 'bg-red-50 text-red-700 border-red-200'
                          : 'bg-yellow-50 text-yellow-700 border-yellow-200'}`}>
                        {compliant ? <ShieldCheck className="mr-1 h-3 w-3" /> : <ShieldX className="mr-1 h-3 w-3" />}
                        {z.compliance_status.replace('_', ' ')}
                      </Badge>
                      {d.source === 'linked' && (
                        <Badge variant="outline" className="text-xs bg-blue-50 text-blue-700 border-blue-200">
                          {t('pages.myDevices.agents.linkedBadge')}
                        </Badge>
                      )}
                    </div>
                    {z.credential_refused && (
                      <div className="flex flex-wrap items-center gap-2 text-sm">
                        <span className="text-muted-foreground">{t('pages.myDevices.agents.credentialRefusedFix')}</span>
                        <Button size="sm" variant="outline" onClick={() => navigate('/add-device')}>
                          {t('pages.myDevices.agents.enrollAgain')}
                        </Button>
                      </div>
                    )}
                    {failing.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {failing.map((p, j) => (
                          <Badge key={j} variant="outline" className="text-xs bg-red-50 text-red-700 border-red-200">
                            {p.check_type}: {p.status}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-sm font-semibold" title={complianceTooltip(z.compliance_status)}>{formatCompliancePercent(z.compliance_status, z.compliance_score)}</span>
                    {z.status === 'revoked' ? (
                      <Badge variant="destructive" className="text-xs">{t('pages.myDevices.agents.revokedBadge')}</Badge>
                    ) : z.status !== 'retired' && (
                      <Button size="sm" variant="outline" onClick={() => setRevokeAgentId(z.agent_id)}>
                        {t('pages.myDevices.agents.revoke')}
                      </Button>
                    )}
                  </div>
                </div>
              )
            })}
          </CardContent>
        </Card>
      )}

      {/* Summary Cards */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">{t('pages.myDevices.stats.total')}</CardTitle>
            <Monitor className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{devices.length}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">{t('pages.myDevices.stats.trusted')}</CardTitle>
            <ShieldCheck className="h-4 w-4 text-green-600" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-green-600">{trustedCount}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">{t('pages.myDevices.stats.untrusted')}</CardTitle>
            <ShieldX className="h-4 w-4 text-amber-600" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-amber-600">{untrustedCount}</div>
          </CardContent>
        </Card>
      </div>

      {/* Devices List */}
      <Card>
        <CardHeader>
          <CardTitle>{t('pages.myDevices.list.title')}</CardTitle>
          <CardDescription>
            {t('pages.myDevices.list.hint')}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="flex flex-col items-center justify-center py-12">
              <LoadingSpinner size="lg" />
              <p className="mt-4 text-sm text-muted-foreground">{t('pages.myDevices.list.loading')}</p>
            </div>
          ) : isError ? (
            <QueryError error={error} resource={t('pages.myDevices.resourceName')} />
          ) : devices.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
              <Monitor className="h-12 w-12 text-muted-foreground/40 mb-3" />
              <p className="font-medium">{t('pages.myDevices.list.empty')}</p>
              <p className="text-sm">{t('pages.myDevices.list.emptyHint')}</p>
            </div>
          ) : (
            <div className="space-y-4">
              {devices.map((device) => (
                <div
                  key={device.id}
                  className="flex items-center justify-between p-4 border rounded-lg hover:bg-muted/50 transition-colors"
                >
                  <div className="flex items-center gap-4">
                    <div className={`p-3 rounded-lg ${device.trusted ? 'bg-green-100 text-green-700' : 'bg-muted text-muted-foreground'}`}>
                      {getDeviceIcon(device.device_type)}
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{device.name}</span>
                        {device.trusted ? (
                          <Badge className="bg-green-100 text-green-800">
                            <ShieldCheck className="h-3 w-3 mr-1" />
                            {t('pages.myDevices.badges.trusted')}
                          </Badge>
                        ) : (
                          <Badge variant="secondary">
                            <Shield className="h-3 w-3 mr-1" />
                            {t('pages.myDevices.badges.untrusted')}
                          </Badge>
                        )}
                        {!device.trusted && device.trust_requested && (
                          <Badge variant="outline">{t('pages.myDevices.badges.trustPending')}</Badge>
                        )}
                        {device.trusted && zitiIdentity?.linked && zitiIdentity?.enrolled ? (
                          <Badge className="bg-emerald-100 text-emerald-800">
                            <Wifi className="h-3 w-3 mr-1" />
                            {t('pages.myDevices.badges.networkActive')}
                          </Badge>
                        ) : device.trusted && zitiIdentity?.linked && !zitiIdentity?.enrolled ? (
                          <Badge className="bg-yellow-100 text-yellow-800">
                            {t('pages.myDevices.badges.setupUnfinished')}
                          </Badge>
                        ) : !device.trusted ? (
                          <Badge variant="outline" className="text-muted-foreground">
                            <WifiOff className="h-3 w-3 mr-1" />
                            {t('pages.myDevices.badges.noNetwork')}
                          </Badge>
                        ) : null}
                      </div>
                      <div className="text-sm text-muted-foreground">
                        {device.ip_address}
                        {device.location && ` - ${device.location}`}
                      </div>
                      <div className="text-xs text-muted-foreground mt-1">
                        {t('pages.myDevices.list.lastSeenRegistered', { lastSeen: formatDate(device.last_seen_at), registered: formatDate(device.created_at) })}
                      </div>
                    </div>
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="sm">
                        <MoreHorizontal className="h-4 w-4" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem onClick={() => handleEdit(device)}>
                        <Edit className="h-4 w-4 mr-2" />
                        {t('pages.myDevices.menu.rename')}
                      </DropdownMenuItem>
                      {!device.trusted && !device.trust_requested && (
                        <DropdownMenuItem onClick={() => handleTrust(device)}>
                          <ShieldCheck className="h-4 w-4 mr-2" />
                          {t('pages.myDevices.menu.requestTrust')}
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        onClick={() => handleDelete(device)}
                        className="text-red-600 focus:text-red-600"
                      >
                        <Trash2 className="h-4 w-4 mr-2" />
                        {t('pages.myDevices.menu.remove')}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <AlertDialog open={!!revokeAgentId} onOpenChange={(open) => !open && setRevokeAgentId(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('pages.myDevices.revokeDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>{t('pages.myDevices.revokeDialog.description')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => revokeAgentId && revokeMutation.mutate(revokeAgentId)}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('pages.myDevices.revokeDialog.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Register Device Dialog */}
      <Dialog open={registerDialog} onOpenChange={setRegisterDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('pages.myDevices.registerThis')}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="device-name">{t('pages.myDevices.registerDialog.nameLabel')}</Label>
              <Input
                id="device-name"
                placeholder={t('pages.myDevices.registerDialog.placeholder')}
                value={newDeviceName}
                onChange={(e) => setNewDeviceName(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t('pages.myDevices.registerDialog.hint')}
              </p>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRegisterDialog(false)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={() => registerMutation.mutate({ name: newDeviceName })}>
              {t('pages.myDevices.registerDialog.submit')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Edit Device Dialog */}
      <Dialog open={editDialog} onOpenChange={setEditDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('pages.myDevices.editDialog.title')}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="edit-name">{t('pages.myDevices.registerDialog.nameLabel')}</Label>
              <Input
                id="edit-name"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditDialog(false)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={() => selectedDevice && updateMutation.mutate({ id: selectedDevice.id, name: editName })}>
              {t('pages.myDevices.editDialog.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Request Trust Dialog */}
      <Dialog open={trustDialog} onOpenChange={setTrustDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('pages.myDevices.trustDialog.title')}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">
              {t('pages.myDevices.trustDialog.description')}
            </p>
            <div className="space-y-2">
              <Label htmlFor="justification">{t('pages.myDevices.trustDialog.justification')}</Label>
              <Textarea
                id="justification"
                placeholder={t('pages.myDevices.trustDialog.placeholder')}
                value={trustJustification}
                onChange={(e) => setTrustJustification(e.target.value)}
                rows={3}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTrustDialog(false)}>
              {t('common.cancel')}
            </Button>
            <Button onClick={() => selectedDevice && trustMutation.mutate({ id: selectedDevice.id, justification: trustJustification })}>
              {t('pages.myDevices.trustDialog.submit')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation */}
      <AlertDialog open={deleteDialog} onOpenChange={setDeleteDialog}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('pages.myDevices.deleteDialog.title')}</AlertDialogTitle>
            <AlertDialogDescription>
              {t('pages.myDevices.deleteDialog.description', { name: selectedDevice?.name ?? '' })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => selectedDevice && deleteMutation.mutate(selectedDevice.id)}
              className="bg-red-600 hover:bg-red-700"
            >
              {t('pages.myDevices.deleteDialog.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
