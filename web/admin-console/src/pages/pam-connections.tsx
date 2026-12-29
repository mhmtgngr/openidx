import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Folder, FolderPlus, Plus, Search, Star, Play, Eye, Trash2, Pencil, Upload,
  Server, Terminal, Monitor, Globe, KeyRound, StickyNote, CreditCard, ShieldCheck, Shield,
  Send, Copy, Lock, Route, AlertTriangle, AppWindow, RefreshCw, Users,
} from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Button } from '../components/ui/button'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Textarea } from '../components/ui/textarea'
import { Badge } from '../components/ui/badge'
import { Checkbox } from '../components/ui/checkbox'
import { LoadingSpinner } from '../components/ui/loading-spinner'
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from '../components/ui/dialog'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '../components/ui/alert-dialog'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '../components/ui/select'
import {
  api, PamEntry, PamEntryType, PamFolder, PamEntryInput, PamConnectResult, PamImportResult, PamRdpCertMode, PamRdpCertificate,
} from '../lib/api'
import { useToast } from '../hooks/use-toast'
import { QueryError } from '../components/query-error'
import { useRevealedSecret, copyWithWarning } from '../lib/secret-reveal'
import { TerminalSession } from '../components/remote/terminal-session'
import { connectionPathSteps, ztnaRefusal } from '../lib/connection-path'
import { remoteAppArgsLookSecret, remoteAppSecretHint } from '../lib/remote-app'
import { openPamSessionWindow } from '../lib/pam-session-handoff'
import { ModerationWaitDialog } from '../components/moderation-wait-dialog'
import { useSessionNotice } from '../hooks/use-session-notice'
import { statusLines, refusalMessage, PAM_GUIDE_URL } from '../lib/pam-clarity'
import { apiErrorBody } from '../lib/api-error'
import { parseFingerprints } from '../lib/pam-cert'
import { PamEntryAccessDialog } from '../components/pam-entry-access-dialog'
import { useAuth } from '../lib/auth'
import { RotationPolicyDialog } from '../components/rotation-policy-dialog'
import { rotationPrefillFromEntry, type PolicyFormState } from '../lib/rotation-policy-form'
import type { VaultRotationPolicy } from '../lib/api'

// Icon + accent per entry type, so the list reads like RDM's typed tree.
const typeIcon = (t: string) => {
  switch (t) {
    case 'rdp': return Monitor
    case 'windows_app_host': return AppWindow
    case 'ssh':
    case 'telnet': return Terminal
    case 'vnc': return Server
    case 'website':
    case 'website_login': return Globe
    case 'credential':
    case 'ssh_key':
    case 'api_key':
    case 'certificate': return KeyRound
    case 'credit_card':
    case 'bank_account': return CreditCard
    default: return StickyNote
  }
}

const kindBadge: Record<string, string> = {
  session: 'bg-blue-100 text-blue-800',
  credential: 'bg-purple-100 text-purple-800',
  info: 'bg-muted text-foreground',
}

// Common RemoteApp publications; picking one pre-fills the alias/args so
// admins don't have to know Guacamole's parameter names. Aliases must match
// what the RDS host publishes (New-RDRemoteApp -Alias ...).
// Product names — deliberately untranslated.
const remoteAppPresets: { label: string; alias: string; args?: string }[] = [
  { label: 'SQL Server Management Studio', alias: 'SSMS', args: '-E' },
  { label: 'PowerShell', alias: 'PowerShell' },
  { label: 'Visual Studio Code', alias: 'Code' },
  { label: 'Google Chrome', alias: 'Chrome' },
]

const emptyForm: PamEntryInput = {
  name: '', entry_type: 'rdp', description: '', tags: [],
  hostname: '', port: 0, username: '', domain: '', url: '',
  settings: {}, secret: '', credential_entry_id: '',
  allow_reveal: false, require_approval: false, require_moderator: false, record_session: false,
  // A new entry checks the RDP certificate, keeps the clipboard and has no
  // file transfer: the server's defaults, sent so the form shows them.
  rdp_cert_mode: 'verify', rdp_cert_fingerprints: [],
  allow_copy: true, allow_paste: true, allow_file_transfer: false,
}

// FileReader rather than File.text(): same result, and it exists everywhere the
// console runs (including the test DOM).
function readFileText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result ?? ''))
    reader.onerror = () => reject(reader.error)
    reader.readAsText(file)
  })
}

// Refusals of a save that the console explains in the reader's language.
const saveRefusals = [
  'target_change_needs_credential', 'target_change_rotated_credential',
  'credential_link_admin_only', 'entry_policy_admin_only',
]

export function PamConnectionsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const { hasRole } = useAuth()

  const [selectedFolder, setSelectedFolder] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [favoritesOnly, setFavoritesOnly] = useState(false)

  const [showEntryDialog, setShowEntryDialog] = useState(false)
  // Rotation: one list call, keyed by secret, drives the per-entry chip.
  const { data: rotationPoliciesData } = useQuery({
    queryKey: ['rotation-policies'],
    queryFn: () => api.vault.listPolicies(),
    retry: false,
  })
  const policyBySecret = useMemo(() => {
    const m = new Map<string, VaultRotationPolicy>()
    for (const p of rotationPoliciesData?.policies ?? []) m.set(p.secret_id, p)
    return m
  }, [rotationPoliciesData])
  const [rotationPrefill, setRotationPrefill] = useState<Partial<PolicyFormState> | null>(null)
  // An entry whose session waits for a moderator, while the user asks for one.
  const [waitingFor, setWaitingFor] = useState<{ id: string; name: string } | null>(null)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [form, setForm] = useState<PamEntryInput>(emptyForm)
  // The pinned fingerprints as typed; parsed into the form on save.
  const [pinText, setPinText] = useState('')
  const [readCert, setReadCert] = useState<PamRdpCertificate | null>(null)

  const [showFolderDialog, setShowFolderDialog] = useState(false)
  const [folderName, setFolderName] = useState('')

  const [showImport, setShowImport] = useState(false)
  const [importData, setImportData] = useState('')
  const [importResult, setImportResult] = useState<PamImportResult | null>(null)

  // Clientless in-browser SSH terminal (wasm-ssh renderer). When set, a dialog
  // hosts the xterm session for this entry instead of opening a guac tab.
  const [terminalEntry, setTerminalEntry] = useState<PamEntry | null>(null)

  const [revealFor, setRevealFor] = useState<PamEntry | null>(null)
  const [revealReason, setRevealReason] = useState('')
  // Revealed plaintext auto-clears after the TTL and on unmount (never lingers in state).
  const { value: revealedValue, reveal: revealSecret, clear: clearRevealed } = useRevealedSecret()

  const [requestFor, setRequestFor] = useState<PamEntry | null>(null)
  const [requestReason, setRequestReason] = useState('')

  const [deleteEntry, setDeleteEntry] = useState<PamEntry | null>(null)

  // "How does this connect" explainer dialog for a session entry.
  const [pathEntry, setPathEntry] = useState<PamEntry | null>(null)
  // Only an administrator may change who has access; see the grants routes.
  const canGrant = hasRole('admin') || hasRole('super_admin')
  const [accessFor, setAccessFor] = useState<PamEntry | null>(null)

  const { data: typesData } = useQuery({
    queryKey: ['pam-entry-types'],
    queryFn: () => api.pam.listEntryTypes(),
  })
  const entryTypes: PamEntryType[] = typesData?.types || []

  const { data: foldersData } = useQuery({
    queryKey: ['pam-folders'],
    queryFn: () => api.pam.listFolders(),
  })
  const folders: PamFolder[] = foldersData?.folders || []

  const { data: entriesData, isLoading, isError, error } = useQuery({
    queryKey: ['pam-entries', selectedFolder, search, favoritesOnly],
    queryFn: () => api.pam.listEntries({
      folder_id: selectedFolder || undefined,
      q: search || undefined,
      favorites: favoritesOnly || undefined,
    }),
  })
  const entries: PamEntry[] = useMemo(() => entriesData?.entries || [], [entriesData])

  const credentialEntries = useMemo(
    () => entries.filter((e) => e.kind === 'credential'),
    [entries],
  )

  // How many loaded session entries borrow each credential entry's secret —
  // makes the credential ↔ session relationship visible from both sides.
  const credentialUsage = useMemo(() => {
    const usage = new Map<string, string[]>()
    for (const e of entries) {
      if (e.credential_entry_id) {
        usage.set(e.credential_entry_id, [...(usage.get(e.credential_entry_id) || []), e.name])
      }
    }
    return usage
  }, [entries])

  const selectedType = entryTypes.find((t) => t.type === form.entry_type)

  // An editor who is not an administrator describes an entry; its protection is
  // the administrator's, and the API refuses a save that changes it
  // (entry_policy_admin_only). The address of an overlay entry is part of that.
  const policyLocked = !!editingId && !canGrant
  const addressLocked = policyLocked && !!entries.find((e) => e.id === editingId)?.ziti_enabled

  // RemoteApp (single published Windows app instead of a full desktop). These
  // are plain Guacamole RDP parameters carried in the entry's settings JSON —
  // the backend already forwards non-reserved settings to guacd, so SSMS &co
  // launch passwordless through the existing vault-injected flow.
  const settingStr = (key: string): string => {
    const v = form.settings?.[key]
    return typeof v === 'string' ? v : ''
  }
  const setSetting = (key: string, value: string) =>
    setForm((f) => {
      const next: Record<string, unknown> = { ...(f.settings || {}) }
      if (value) next[key] = value
      else delete next[key]
      return { ...f, settings: next }
    })
  // Guacamole expects RemoteApp aliases in the "||alias" form the RDS host
  // registers them under; prefix automatically so admins can type "SSMS".
  const setRemoteAppAlias = (raw: string) => {
    const trimmed = raw.trim()
    setSetting('remote-app', trimmed && !trimmed.startsWith('||') ? `||${trimmed}` : trimmed)
  }

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['pam-entries'] })
    queryClient.invalidateQueries({ queryKey: ['pam-folders'] })
  }

  const readCertificate = useMutation({
    mutationFn: (id: string) => api.pam.readRdpCertificate(id),
    onSuccess: (r) => setReadCert(r.certificate),
    onError: (e: Error) => {
      setReadCert(null)
      const code = apiErrorBody(e)?.code
      toast({
        title: t('pages.pamConnections.toasts.certReadFailed'),
        description: code === 'rdp_no_tls'
          ? t('pages.pamConnections.toasts.certNoTLS')
          : code === 'rdp_certificate_overlay'
            ? t('pages.pamConnections.toasts.certOverlay')
            : e.message,
        variant: 'destructive',
      })
    },
  })

  const saveEntry = useMutation({
    mutationFn: () => {
      const body: PamEntryInput = {
        ...form,
        // A new entry goes into the folder on screen; a saved one stays where it is.
        folder_id: form.folder_id || (editingId ? undefined : selectedFolder) || undefined,
        port: form.port ? Number(form.port) : undefined,
        secret: form.secret || undefined,
        credential_entry_id: form.credential_entry_id || undefined,
      }
      if (selectedType?.protocol === 'rdp' && form.rdp_cert_mode !== undefined) {
        body.rdp_cert_fingerprints = parseFingerprints(pinText)
      } else {
        // Not an RDP entry: the server keeps 'verify' and no pin.
        delete body.rdp_cert_mode
        delete body.rdp_cert_fingerprints
      }
      return editingId ? api.pam.updateEntry(editingId, body) : api.pam.createEntry(body)
    },
    onSuccess: () => {
      invalidate()
      setShowEntryDialog(false)
      setForm(emptyForm)
      setEditingId(null)
      toast({
        title: editingId
          ? t('pages.pamConnections.toasts.entryUpdated')
          : t('pages.pamConnections.toasts.entryCreated'),
      })
    },
    onError: (e: Error) => {
      const code = String(apiErrorBody(e)?.code)
      toast({
        title: t('pages.pamConnections.toasts.saveFailed'),
        description: saveRefusals.includes(code)
          ? t(`pages.pamConnections.toasts.saveRefused.${code}`, { field: String(apiErrorBody(e)?.field ?? '') })
          : e.message,
        variant: 'destructive',
      })
    },
  })

  const createFolder = useMutation({
    mutationFn: () => api.pam.createFolder({ name: folderName, parent_id: selectedFolder || undefined }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pam-folders'] })
      setShowFolderDialog(false)
      setFolderName('')
      toast({ title: t('pages.pamConnections.toasts.folderCreated') })
    },
  })

  const toggleFavorite = useMutation({
    mutationFn: (entry: PamEntry) =>
      entry.favorite ? api.pam.unfavorite(entry.id) : api.pam.favorite(entry.id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['pam-entries'] }),
  })

  const connect = useMutation({
    mutationFn: (vars: { id: string; name: string }) => api.pam.connect(vars.id),
    onSuccess: (res: PamConnectResult, vars) => {
      // Each session gets its OWN window pointed at the chrome-less
      // /pam-session wrapper — never the raw guac URL, because that URL carries
      // a bearer token and because the wrapper shows OpenIDX messaging on
      // failure instead of Guacamole's own home/connection-manager. The
      // handoff, including the overlay flag the wrapper needs to explain a
      // failed overlay launch, is built in one place for both launchers.
      if (openPamSessionWindow(res, vars.name)) {
        toast({
          title: t('pages.pamConnections.toasts.launched'),
          description: res.credential_injected
            ? t('pages.pamConnections.toasts.launchedInjected')
            : undefined,
        })
      } else {
        toast({ title: t('pages.pamConnections.toasts.nothingToLaunch'), variant: 'destructive' })
      }
    },
    // The refusal's reason is in the response body: the error itself only says
    // which status came back, so a check on its message never matched.
    onError: (e: Error, vars) => {
      const body = apiErrorBody(e)
      if (body?.moderation_required || body?.code === 'moderation_required') {
        setWaitingFor({ id: vars.id, name: vars.name })
      } else if (body?.approval_required) {
        toast({
          title: t('pages.pamConnections.toasts.approvalRequired'),
          description: t('pages.pamConnections.toasts.approvalRequiredDesc'),
          variant: 'destructive',
        })
      } else {
        const status = (e as { response?: { status?: number } }).response?.status
        const msg = refusalMessage(status, body)
        toast({
          title: t('pages.pamConnections.toasts.launchFailed'),
          description: `${typeof body?.error === 'string' ? body.error : e.message} ${t(msg.key, msg.values)}`,
          variant: 'destructive',
        })
      }
    },
  })

  // launch dispatches on the entry's renderer: wasm-ssh opens the in-browser
  // terminal dialog (no guac tab); everything else uses the existing connect
  // flow (guacamole tab / website URL). The permission + approval gate is
  // enforced server-side for both paths.
  const { guard: guardNotice, notice: sessionNotice } = useSessionNotice()
  const launch = (entry: PamEntry) => guardNotice(entry, () => {
    // The browser terminal records nothing, so where every session is recorded
    // the entry opens through the broker.
    if (entry.renderer === 'wasm-ssh' && !broker?.records_every_session) {
      setTerminalEntry(entry)
      return
    }
    connect.mutate({ id: entry.id, name: entry.name })
  })

  const del = useMutation({
    mutationFn: (id: string) => api.pam.deleteEntry(id),
    onSuccess: () => {
      invalidate()
      setDeleteEntry(null)
      toast({ title: t('pages.pamConnections.toasts.entryDeleted') })
    },
  })

  const { data: broker } = useQuery({
    queryKey: ['pam-broker-status'],
    queryFn: () => api.pam.brokerStatus(),
  })
  const zitiAvailable = broker?.reach_modes?.includes('ziti') ?? false
  const requireZTNA = broker?.require_ztna

  const toggleZiti = useMutation({
    mutationFn: (entry: PamEntry) =>
      entry.ziti_enabled ? api.pam.disableZiti(entry.id) : api.pam.enableZiti(entry.id),
    onSuccess: (res: { reach_mode: string }) => {
      invalidate()
      toast({
        title: res.reach_mode === 'ziti'
          ? t('pages.pamConnections.toasts.zitiEnabled')
          : t('pages.pamConnections.toasts.zitiDisabled'),
        description: res.reach_mode === 'ziti'
          ? t('pages.pamConnections.toasts.zitiEnabledDesc')
          : t('pages.pamConnections.toasts.zitiDisabledDesc'),
      })
    },
    onError: (e: Error) =>
      toast({
        title: t('pages.pamConnections.toasts.zitiFailed'),
        description: e.message,
        variant: 'destructive',
      }),
  })

  const reveal = useMutation({
    mutationFn: () => api.pam.reveal(revealFor!.id, revealReason),
    onSuccess: (res: { value: string }) => revealSecret(res.value),
    onError: (e: Error) =>
      toast({
        title: t('pages.pamConnections.toasts.revealFailed'),
        description: e.message,
        variant: 'destructive',
      }),
  })

  const requestAccess = useMutation({
    mutationFn: () => api.pam.requestAccess(requestFor!.id, requestReason),
    onSuccess: () => {
      setRequestFor(null)
      setRequestReason('')
      toast({
        title: t('pages.pamConnections.toasts.accessRequested'),
        description: t('pages.pamConnections.toasts.accessRequestedDesc'),
      })
    },
  })

  const runImport = useMutation({
    mutationFn: () => api.pam.importRDM(importData, selectedFolder || undefined),
    onSuccess: (res: PamImportResult) => {
      setImportResult(res)
      setImportData('')
      invalidate()
      toast({
        title: t('pages.pamConnections.toasts.importComplete'),
        description: t('pages.pamConnections.toasts.importCompleteDesc', {
          entries: res.entries_created,
          folders: res.folders_created,
        }),
      })
    },
    onError: (e: Error) =>
      toast({
        title: t('pages.pamConnections.toasts.importFailed'),
        description: e.message,
        variant: 'destructive',
      }),
  })

  const openCreate = () => {
    setEditingId(null)
    setForm({ ...emptyForm, folder_id: selectedFolder || undefined })
    setPinText('')
    setReadCert(null)
    setShowEntryDialog(true)
  }

  const openEdit = (entry: PamEntry) => {
    setEditingId(entry.id)
    setForm({
      folder_id: entry.folder_id, name: entry.name, entry_type: entry.entry_type,
      description: entry.description, tags: entry.tags, hostname: entry.hostname,
      port: entry.port, username: entry.username, domain: entry.domain, url: entry.url,
      settings: entry.settings || {},
      secret: '', credential_entry_id: entry.credential_entry_id,
      allow_reveal: entry.allow_reveal, require_approval: entry.require_approval,
      require_moderator: !!entry.require_moderator,
      record_session: entry.record_session, renderer: entry.renderer,
      // Not in the form: sent back as read, so that a save does not clear them.
      dual_control_required: entry.dual_control_required,
      exclusive_checkout: entry.exclusive_checkout,
      break_glass_enabled: entry.break_glass_enabled,
      // An older service sends none of these; leaving them undefined keeps
      // them out of the update, so the server keeps what the entry has.
      rdp_cert_mode: entry.rdp_cert_mode,
      rdp_cert_fingerprints: entry.rdp_cert_fingerprints,
      allow_copy: entry.allow_copy, allow_paste: entry.allow_paste,
      allow_file_transfer: entry.allow_file_transfer,
    })
    setPinText((entry.rdp_cert_fingerprints || []).join('\n'))
    setReadCert(null)
    setShowEntryDialog(true)
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Server className="h-6 w-6" /> {t('nav.items.connections')}
          </h1>
          <p className="text-muted-foreground">{t('pages.pamConnections.subtitle')}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => { setImportResult(null); setShowImport(true) }}>
            <Upload className="h-4 w-4 mr-1" /> {t('pages.pamConnections.importRdm')}
          </Button>
          <Button variant="outline" onClick={() => setShowFolderDialog(true)}>
            <FolderPlus className="h-4 w-4 mr-1" /> {t('pages.pamConnections.newFolder')}
          </Button>
          <Button onClick={openCreate}>
            <Plus className="h-4 w-4 mr-1" /> {t('pages.pamConnections.newEntry')}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Folder tree */}
        <Card className="lg:col-span-1 h-fit">
          <CardHeader><CardTitle className="text-sm">{t('pages.pamConnections.folders')}</CardTitle></CardHeader>
          <CardContent className="space-y-1">
            <button
              className={`w-full text-left px-2 py-1.5 rounded text-sm flex items-center gap-2 ${selectedFolder === null ? 'bg-primary/10 font-medium' : 'hover:bg-muted'}`}
              onClick={() => setSelectedFolder(null)}
            >
              <Folder className="h-4 w-4" /> {t('pages.pamConnections.allConnections')}
            </button>
            {folders.map((f) => (
              <button
                key={f.id}
                className={`w-full text-left px-2 py-1.5 rounded text-sm flex items-center justify-between gap-2 ${selectedFolder === f.id ? 'bg-primary/10 font-medium' : 'hover:bg-muted'}`}
                style={{ paddingLeft: f.parent_id ? '1.75rem' : '0.5rem' }}
                onClick={() => setSelectedFolder(f.id)}
              >
                <span className="flex items-center gap-2 truncate"><Folder className="h-4 w-4 shrink-0" /> {f.name}</span>
                <Badge variant="outline" className="shrink-0">{f.entry_count}</Badge>
              </button>
            ))}
          </CardContent>
        </Card>

        {/* Entry list */}
        <div className="lg:col-span-3 space-y-4">
          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <Search className="absolute left-2 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                className="pl-8"
                placeholder={t('pages.pamConnections.searchPlaceholder')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <Button
              variant={favoritesOnly ? 'default' : 'outline'}
              onClick={() => setFavoritesOnly((v) => !v)}
            >
              <Star className="h-4 w-4 mr-1" /> {t('pages.pamConnections.favorites')}
            </Button>
          </div>

          {isLoading ? (
            <div className="flex justify-center py-12"><LoadingSpinner /></div>
          ) : isError ? (
            <QueryError error={error} resource={t('pages.pamConnections.resourceName')} />
          ) : entries.length === 0 ? (
            <Card><CardContent className="py-12 text-center text-muted-foreground">
              {t('pages.pamConnections.empty')}
            </CardContent></Card>
          ) : (
            <div className="space-y-2">
              {entries.map((entry) => {
                const Icon = typeIcon(entry.entry_type)
                const launchable = entry.kind === 'session'
                // Connect only where the API will allow it: an entry is listed on
                // a grant of any action, and connect needs the connect action
                // (#1010). A server that sends no actions keeps the button.
                const mayConnect = !entry.actions || entry.actions.includes('connect')
                // Under PAM_REQUIRE_ZTNA=enforce the server refuses this launch. Say
                // so on the button rather than firing a call whose 403 is the first
                // the operator hears of it.
                const refusedReason = ztnaRefusal(entry, requireZTNA)
                return (
                  <Card key={entry.id} className="hover:border-primary/40 transition-colors">
                    <CardContent className="flex items-center gap-3 py-3">
                      <button onClick={() => toggleFavorite.mutate(entry)} title={t('pages.pamConnections.badges.favorite')}>
                        <Star className={`h-4 w-4 ${entry.favorite ? 'fill-yellow-400 text-yellow-500' : 'text-muted-foreground'}`} />
                      </button>
                      <Icon className="h-5 w-5 text-muted-foreground shrink-0" />
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-medium truncate">{entry.name}</span>
                          <Badge className={kindBadge[entry.kind] || ''}>{entry.entry_type}</Badge>
                          {entry.require_approval && <Lock className="h-3 w-3 text-muted-foreground" aria-label={t('pages.pamConnections.badges.requiresApproval')} />}
                          {statusLines(entry).map((l) => (
                            <Badge key={l.id} variant="outline" title={t(l.key)} data-testid={`pam-rule-${l.id}`}>{t(l.chipKey)}</Badge>
                          ))}
                          {entry.rdp_cert_mode === 'ignore' && (
                            <Badge
                              variant="outline"
                              className="border-amber-500 text-amber-700 dark:text-amber-400"
                              title={t('pages.pamConnections.badges.certNotCheckedTitle')}
                            >
                              <AlertTriangle className="h-3 w-3 mr-1" />
                              {t('pages.pamConnections.badges.certNotChecked')}
                            </Badge>
                          )}
                          {entry.rdp_cert_mode === 'pin' && (
                            <Badge variant="outline" title={t('pages.pamConnections.badges.certPinnedTitle')}>
                              <ShieldCheck className="h-3 w-3 mr-1" />
                              {t('pages.pamConnections.badges.certPinned')}
                            </Badge>
                          )}
                          {entry.allow_file_transfer && (
                            <Badge variant="outline" title={t('pages.pamConnections.badges.fileTransferTitle')}>
                              {t('pages.pamConnections.badges.fileTransfer')}
                            </Badge>
                          )}
                          {typeof entry.settings['remote-app'] === 'string' && entry.settings['remote-app'] !== '' && (
                            <Badge
                              variant="outline"
                              title={t('pages.pamConnections.badges.remoteAppTitle')}
                            >
                              {t('pages.pamConnections.badges.remoteApp', {
                                alias: String(entry.settings['remote-app']).replace(/^\|\|/, ''),
                              })}
                            </Badge>
                          )}
                          {entry.has_secret && <Badge variant="outline" title={t('pages.pamConnections.badges.vaultedSecret')}><KeyRound className="h-3 w-3" /></Badge>}
                          {entry.vault_secret_id && rotationPoliciesData && (
                            <RotationChip policy={policyBySecret.get(entry.vault_secret_id)} />
                          )}
                          {entry.ziti_enabled && <Badge className="bg-emerald-100 text-emerald-800" title={t('pages.pamConnections.badges.zitiTitle')}><Shield className="h-3 w-3 mr-1" />{t('pages.pamConnections.badges.ziti')}</Badge>}
                          {entry.kind === 'credential' && (credentialUsage.get(entry.id)?.length ?? 0) > 0 && (
                            <Badge
                              variant="outline"
                              title={t('pages.pamConnections.badges.usedByTitle', {
                                names: credentialUsage.get(entry.id)!.join(', '),
                              })}
                            >
                              {t('pages.pamConnections.badges.usedBy', {
                                count: credentialUsage.get(entry.id)!.length,
                              })}
                            </Badge>
                          )}
                        </div>
                        <div className="text-xs text-muted-foreground truncate">
                          {entry.hostname && <span>{entry.username ? `${entry.username}@` : ''}{entry.hostname}{entry.port ? `:${entry.port}` : ''}</span>}
                          {entry.url && <span>{entry.url}</span>}
                          {entry.credential_entry_name && (
                            <span>
                              {' · '}
                              {t('pages.pamConnections.badges.linkedCredential', {
                                name: entry.credential_entry_name,
                              })}
                            </span>
                          )}
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        {launchable && mayConnect && (
                          <Button
                            size="sm"
                            onClick={() => launch(entry)}
                            disabled={connect.isPending || !!refusedReason}
                            title={refusedReason ?? undefined}
                          >
                            <Play className="h-4 w-4 mr-1" /> {t('pages.pamConnections.actions.connect')}
                          </Button>
                        )}
                        {entry.require_approval && (
                          <Button size="sm" variant="outline" onClick={() => { setRequestFor(entry); setRequestReason('') }} title={t('pages.pamConnections.actions.requestAccess')}>
                            <Send className="h-4 w-4" />
                          </Button>
                        )}
                        {entry.has_secret && entry.allow_reveal && (
                          <Button size="sm" variant="outline" onClick={() => { setRevealFor(entry); setRevealReason(''); clearRevealed() }} title={t('pages.pamConnections.actions.revealSecret')}>
                            <Eye className="h-4 w-4" />
                          </Button>
                        )}
                        {launchable && (zitiAvailable || entry.ziti_enabled) && (
                          <Button
                            size="sm"
                            variant={entry.ziti_enabled ? 'default' : 'outline'}
                            onClick={() => toggleZiti.mutate(entry)}
                            // Under enforcement the service refuses to move an
                            // overlay entry back to direct reach (409
                            // ztna_required_direct_reach); the button says so
                            // rather than firing a request that is refused.
                            disabled={toggleZiti.isPending || (entry.ziti_enabled && requireZTNA === 'enforce')}
                            title={entry.ziti_enabled
                              ? requireZTNA === 'enforce'
                                ? t('pages.pamConnections.actions.zitiDisableEnforced')
                                : t('pages.pamConnections.actions.zitiDisable')
                              : t('pages.pamConnections.actions.zitiEnable')}
                          >
                            <Shield className="h-4 w-4" />
                          </Button>
                        )}
                        {launchable && (
                          <Button size="sm" variant="ghost" onClick={() => setPathEntry(entry)} title={t('pages.pamConnections.actions.launchPath')}>
                            <Route className="h-4 w-4" />
                          </Button>
                        )}
                        {entry.vault_secret_id && rotationPoliciesData && !policyBySecret.has(entry.vault_secret_id) && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => setRotationPrefill(rotationPrefillFromEntry(entry))}
                            title={t('pages.pamConnections.actions.enableRotation')}
                            aria-label={t('pages.pamConnections.actions.enableRotation')}
                          >
                            <RefreshCw className="h-4 w-4" />
                          </Button>
                        )}
                        {canGrant && (
                          <Button size="sm" variant="ghost" onClick={() => setAccessFor(entry)} title={t('pages.pamConnections.actions.manageAccess')}>
                            <Users className="h-4 w-4" />
                          </Button>
                        )}
                        <Button size="sm" variant="ghost" onClick={() => openEdit(entry)} title={t('pages.pamConnections.actions.edit')}>
                          <Pencil className="h-4 w-4" />
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setDeleteEntry(entry)} title={t('pages.pamConnections.actions.delete')}>
                          <Trash2 className="h-4 w-4 text-destructive" />
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                )
              })}
            </div>
          )}
        </div>
      </div>

      {rotationPrefill && (
        <RotationPolicyDialog
          open
          onOpenChange={(o) => { if (!o) setRotationPrefill(null) }}
          initial={rotationPrefill}
        />
      )}

      {/* Entry create/edit dialog */}
      <Dialog open={showEntryDialog} onOpenChange={setShowEntryDialog}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              {editingId
                ? t('pages.pamConnections.entryDialog.editTitle')
                : t('pages.pamConnections.entryDialog.createTitle')}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            {policyLocked && (
              <p role="note" className="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-xs">
                <Lock className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                {t('pages.pamConnections.entryDialog.adminOnlyNote')}
              </p>
            )}
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label htmlFor="pam-connections-type" className="text-sm font-medium">{t('pages.pamConnections.entryDialog.type')}</label>
                <Select value={form.entry_type} onValueChange={(v) => setForm((f) => ({ ...f, entry_type: v }))} disabled={!!editingId}>
                  <SelectTrigger id="pam-connections-type"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {entryTypes.map((t) => (
                      <SelectItem key={t.type} value={t.type}>{t.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.name')}</label>
                <Input value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder={t('pages.pamConnections.entryDialog.namePlaceholder')} />
              </div>
            </div>

            {selectedType?.protocol && (
              <div className="grid grid-cols-3 gap-4">
                <div className="col-span-2">
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.hostname')}</label>
                  <Input value={form.hostname} disabled={addressLocked} onChange={(e) => setForm((f) => ({ ...f, hostname: e.target.value }))} placeholder={t('pages.pamConnections.entryDialog.hostnamePlaceholder')} />
                </div>
                <div>
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.port')}</label>
                  <Input type="number" value={form.port || ''} disabled={addressLocked} onChange={(e) => setForm((f) => ({ ...f, port: Number(e.target.value) }))} placeholder={t('pages.pamConnections.entryDialog.portPlaceholder')} />
                </div>
              </div>
            )}

            {form.entry_type === 'website' && (
              <div>
                <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.url')}</label>
                <Input value={form.url} onChange={(e) => setForm((f) => ({ ...f, url: e.target.value }))} placeholder="https://portal.corp" />
              </div>
            )}

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.username')}</label>
                <Input value={form.username} onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))} placeholder={t('pages.pamConnections.entryDialog.usernamePlaceholder')} />
              </div>
              {form.entry_type === 'rdp' && (
                <div>
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.domain')}</label>
                  <Input value={form.domain} onChange={(e) => setForm((f) => ({ ...f, domain: e.target.value }))} placeholder={t('pages.pamConnections.entryDialog.domainPlaceholder')} />
                </div>
              )}
            </div>

            {form.entry_type === 'rdp' && (
              <div className="rounded-md border p-3 space-y-3">
                <div>
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.securityMode')}</label>
                  <p className="text-xs text-muted-foreground">
                    {t('pages.pamConnections.entryDialog.securityHintBefore')}
                    <strong>{t('pages.pamConnections.entryDialog.securityHintStrong')}</strong>
                    {t('pages.pamConnections.entryDialog.securityHintAfter')}
                  </p>
                  <Select
                    value={settingStr('security') || 'default'}
                    disabled={policyLocked}
                    onValueChange={(v) => setSetting('security', v === 'default' ? '' : v)}
                  >
                    <SelectTrigger aria-label={t('pages.pamConnections.entryDialog.securityModeLabel')}><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="default">{t('pages.pamConnections.entryDialog.securityDefault')}</SelectItem>
                      <SelectItem value="any">{t('pages.pamConnections.entryDialog.securityAny')}</SelectItem>
                      <SelectItem value="nla">NLA</SelectItem>
                      <SelectItem value="tls">TLS</SelectItem>
                      <SelectItem value="rdp">{t('pages.pamConnections.entryDialog.securityStandard')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <p className="text-sm font-medium">{t('pages.pamConnections.entryDialog.remoteAppTitle')}</p>
                  <p className="text-xs text-muted-foreground">
                    {t('pages.pamConnections.entryDialog.remoteAppHint')}
                  </p>
                </div>
                <div>
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.preset')}</label>
                  <Select
                    value="custom"
                    disabled={policyLocked}
                    onValueChange={(v) => {
                      const preset = remoteAppPresets.find((p) => p.alias === v)
                      if (!preset) return
                      setForm((f) => ({
                        ...f,
                        settings: {
                          ...(f.settings || {}),
                          'remote-app': `||${preset.alias}`,
                          ...(preset.args ? { 'remote-app-args': preset.args } : {}),
                        },
                      }))
                    }}
                  >
                    <SelectTrigger aria-label={t('pages.pamConnections.entryDialog.presetPlaceholder')}>
                      <SelectValue placeholder={t('pages.pamConnections.entryDialog.presetPlaceholder')} />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="custom">{t('pages.pamConnections.entryDialog.presetCustom')}</SelectItem>
                      {remoteAppPresets.map((p) => (
                        <SelectItem key={p.alias} value={p.alias}>{p.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.programAlias')}</label>
                    <Input
                      value={settingStr('remote-app').replace(/^\|\|/, '')}
                      onChange={(e) => setRemoteAppAlias(e.target.value)}
                      disabled={policyLocked}
                      placeholder="SSMS"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.workingDirectory')}</label>
                    <Input
                      value={settingStr('remote-app-dir')}
                      onChange={(e) => setSetting('remote-app-dir', e.target.value)}
                      disabled={policyLocked}
                      placeholder="C:\Users\Public"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-sm font-medium">{t('pages.pamConnections.entryDialog.args')}</label>
                  <Input
                    value={settingStr('remote-app-args')}
                    onChange={(e) => setSetting('remote-app-args', e.target.value)}
                    disabled={policyLocked}
                    placeholder="-S sql01.corp.local -E"
                    aria-invalid={remoteAppArgsLookSecret(settingStr('remote-app-args'))}
                    className={remoteAppArgsLookSecret(settingStr('remote-app-args')) ? 'border-destructive' : undefined}
                  />
                  {remoteAppArgsLookSecret(settingStr('remote-app-args')) && (
                    <p className="mt-1 flex items-start gap-1.5 text-xs text-destructive">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-px" />
                      <span>{remoteAppSecretHint()}</span>
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* Credential: own secret or linked credential entry */}
            {selectedType?.kind === 'session' && credentialEntries.length > 0 && (
              <div>
                <label htmlFor="pam-connections-linked-credential" className="text-sm font-medium">{t('pages.pamConnections.entryDialog.linkedCredential')}</label>
                <Select
                  value={form.credential_entry_id || 'none'}
                  onValueChange={(v) => setForm((f) => ({ ...f, credential_entry_id: v === 'none' ? '' : v }))}
                >
                  <SelectTrigger id="pam-connections-linked-credential">
                    <SelectValue placeholder={t('pages.pamConnections.entryDialog.ownSecret')} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">{t('pages.pamConnections.entryDialog.ownSecret')}</SelectItem>
                    {credentialEntries.map((c) => (
                      <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}

            {!form.credential_entry_id && (
              <div>
                <label className="text-sm font-medium">
                  {selectedType?.secret_label || t('pages.pamConnections.entryDialog.secret')}
                  {editingId ? t('pages.pamConnections.entryDialog.secretKeepCurrent') : ''}
                </label>
                <Textarea
                  value={form.secret}
                  onChange={(e) => setForm((f) => ({ ...f, secret: e.target.value }))}
                  placeholder={t('pages.pamConnections.entryDialog.secretPlaceholder')}
                  rows={form.entry_type === 'ssh_key' ? 4 : 2}
                />
              </div>
            )}

            <div>
              <label htmlFor="pam-connections-description" className="text-sm font-medium">{t('pages.pamConnections.entryDialog.description')}</label>
              <Input id="pam-connections-description" value={form.description} onChange={(e) => setForm((f) => ({ ...f, description: e.target.value }))} />
            </div>

            <div className="flex flex-wrap gap-4 pt-2">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={form.allow_reveal} disabled={policyLocked} onCheckedChange={(v) => setForm((f) => ({ ...f, allow_reveal: !!v }))} />
                {t('pages.pamConnections.entryDialog.allowReveal')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={form.require_approval} disabled={policyLocked} onCheckedChange={(v) => setForm((f) => ({ ...f, require_approval: !!v }))} />
                {t('pages.pamConnections.entryDialog.requireApproval')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                {/* Recording rules out the browser terminal, which records
                    nothing (the API refuses the pair), so ticking it switches
                    the terminal off. */}
                <Checkbox
                  checked={form.record_session}
                  disabled={policyLocked}
                  onCheckedChange={(v) => setForm((f) => ({ ...f, record_session: !!v, renderer: v && f.renderer === 'wasm-ssh' ? 'guacamole' : f.renderer }))}
                />
                {t('pages.pamConnections.entryDialog.recordSession')}
              </label>
              {/* A moderator watches a session, so an entry that opens none
                  (a website) cannot require one -- the API refuses it too. */}
              <label className="flex items-center gap-2 text-sm" title={t('pages.pamConnections.entryDialog.requireModeratorHint')}>
                <Checkbox
                  checked={!!form.require_moderator}
                  disabled={policyLocked || !selectedType?.protocol}
                  onCheckedChange={(v) => setForm((f) => ({ ...f, require_moderator: !!v, renderer: v && f.renderer === 'wasm-ssh' ? 'guacamole' : f.renderer }))}
                />
                {t('pages.pamConnections.entryDialog.requireModerator')}
              </label>
            </div>
            {/* The session policy (v239): what crosses the session besides
                the screen, and for RDP how the target's certificate is
                checked. An administrator's to change. */}
            {selectedType?.protocol && form.allow_copy !== undefined && (
              <div className="rounded-md border p-3 space-y-3" aria-label={t('pages.pamConnections.entryDialog.sessionPolicy.title')}>
                <p className="text-sm font-medium">{t('pages.pamConnections.entryDialog.sessionPolicy.title')}</p>
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center gap-2 text-sm">
                    <Checkbox checked={!!form.allow_copy} disabled={policyLocked} onCheckedChange={(v) => setForm((f) => ({ ...f, allow_copy: !!v }))} />
                    {t('pages.pamConnections.entryDialog.sessionPolicy.allowCopy')}
                  </label>
                  <label className="flex items-center gap-2 text-sm">
                    <Checkbox checked={!!form.allow_paste} disabled={policyLocked} onCheckedChange={(v) => setForm((f) => ({ ...f, allow_paste: !!v }))} />
                    {t('pages.pamConnections.entryDialog.sessionPolicy.allowPaste')}
                  </label>
                  <label className="flex items-center gap-2 text-sm" title={t('pages.pamConnections.entryDialog.sessionPolicy.fileTransferHint')}>
                    <Checkbox checked={!!form.allow_file_transfer} disabled={policyLocked} onCheckedChange={(v) => setForm((f) => ({ ...f, allow_file_transfer: !!v }))} />
                    {t('pages.pamConnections.entryDialog.sessionPolicy.allowFileTransfer')}
                  </label>
                </div>
                {selectedType.protocol === 'rdp' && form.rdp_cert_mode !== undefined && (
                  <div className="space-y-2">
                    <label htmlFor="pam-connections-cert-mode" className="text-sm font-medium">
                      {t('pages.pamConnections.entryDialog.sessionPolicy.certMode')}
                    </label>
                    <Select
                      value={form.rdp_cert_mode}
                      disabled={policyLocked}
                      onValueChange={(v) => setForm((f) => ({ ...f, rdp_cert_mode: v as PamRdpCertMode }))}
                    >
                      <SelectTrigger id="pam-connections-cert-mode"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {(['verify', 'pin', 'ignore'] as const).map((m) => (
                          <SelectItem key={m} value={m}>{t(`pages.pamConnections.entryDialog.sessionPolicy.certModes.${m}`)}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-xs text-muted-foreground">
                      {t(`pages.pamConnections.entryDialog.sessionPolicy.certModeHints.${form.rdp_cert_mode}`)}
                    </p>
                    {form.rdp_cert_mode === 'ignore' && (
                      <p role="alert" className="flex items-start gap-2 text-xs text-amber-700 dark:text-amber-400">
                        <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                        {t('pages.pamConnections.entryDialog.sessionPolicy.ignoreWarning')}
                      </p>
                    )}
                    {form.rdp_cert_mode === 'pin' && (
                      <div className="space-y-2">
                        <label htmlFor="pam-connections-cert-pins" className="text-sm font-medium">
                          {t('pages.pamConnections.entryDialog.sessionPolicy.fingerprints')}
                        </label>
                        <Textarea
                          id="pam-connections-cert-pins"
                          rows={3}
                          className="font-mono text-xs"
                          placeholder="sha256:ab:cd:…"
                          value={pinText}
                          disabled={policyLocked}
                          onChange={(e) => setPinText(e.target.value)}
                        />
                      </div>
                    )}
                    {editingId && !policyLocked && (
                      <div className="space-y-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={readCertificate.isPending}
                          onClick={() => readCertificate.mutate(editingId)}
                        >
                          <ShieldCheck className="h-4 w-4 mr-1" />
                          {t('pages.pamConnections.entryDialog.sessionPolicy.readCertificate')}
                        </Button>
                        {readCert && (
                          <div className="rounded border bg-muted/40 p-2 text-xs space-y-1" data-testid="pam-read-certificate">
                            <p className="font-mono break-all">{readCert.fingerprint}</p>
                            <p>{t('pages.pamConnections.entryDialog.sessionPolicy.certSubject', { subject: readCert.subject, issuer: readCert.issuer })}</p>
                            <p>{t('pages.pamConnections.entryDialog.sessionPolicy.certValidity', {
                              from: new Date(readCert.not_before).toLocaleDateString(),
                              to: new Date(readCert.not_after).toLocaleDateString(),
                            })}</p>
                            <p>
                              {readCert.trusted
                                ? t('pages.pamConnections.entryDialog.sessionPolicy.certTrusted')
                                : t('pages.pamConnections.entryDialog.sessionPolicy.certUntrusted', {
                                  reason: readCert.self_signed
                                    ? t('pages.pamConnections.entryDialog.sessionPolicy.selfSigned')
                                    : (readCert.trust_error || ''),
                                })}
                            </p>
                            {!parseFingerprints(pinText).includes(readCert.fingerprint) && (
                              <Button
                                type="button"
                                size="sm"
                                variant="secondary"
                                onClick={() => {
                                  setForm((f) => ({ ...f, rdp_cert_mode: 'pin' }))
                                  setPinText((p) => [...parseFingerprints(p), readCert.fingerprint].join('\n'))
                                }}
                              >
                                {t('pages.pamConnections.entryDialog.sessionPolicy.pinThis')}
                              </Button>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
                <p className="text-xs text-muted-foreground">{t('pages.pamConnections.entryDialog.sessionPolicy.adminNote')}</p>
              </div>
            )}
            {/* What policy holds an external (vendor) user's session to on any
                entry, whatever is ticked above (invariants I5 and I7). Shown
                locked, so the form does not suggest these are this entry's to
                switch off for a vendor. */}
            <div className="rounded-md border bg-muted/40 p-3 space-y-2" aria-label={t('pages.pamConnections.entryDialog.externalPolicyTitle')}>
              <p className="text-sm font-medium">{t('pages.pamConnections.entryDialog.externalPolicyTitle')}</p>
              <div className="flex flex-wrap gap-4">
                {(['launchApproval', 'recording', 'overlay', 'hardened'] as const).map((k) => (
                  <label key={k} className="flex items-center gap-2 text-sm text-muted-foreground">
                    <Checkbox checked disabled />
                    {t(`pages.pamConnections.entryDialog.externalPolicy.${k}`)}
                  </label>
                ))}
                <label className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Checkbox checked={false} disabled />
                  {t('pages.pamConnections.entryDialog.externalPolicy.reveal')}
                </label>
              </div>
              <p className="text-xs text-muted-foreground">{t('pages.pamConnections.entryDialog.externalPolicyNote')}</p>
            </div>
            {selectedType?.protocol === 'ssh' && (
              <label className="flex items-center gap-2 text-sm pt-1" title={t('pages.pamConnections.entryDialog.browserTerminalHint')}>
                <Checkbox
                  checked={form.renderer === 'wasm-ssh'}
                  disabled={policyLocked || form.record_session || !!form.require_moderator}
                  onCheckedChange={(v) => setForm((f) => ({ ...f, renderer: v ? 'wasm-ssh' : 'guacamole' }))}
                />
                {t('pages.pamConnections.entryDialog.browserTerminal')}
              </label>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowEntryDialog(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              onClick={() => saveEntry.mutate()}
              disabled={saveEntry.isPending || !form.name || remoteAppArgsLookSecret(settingStr('remote-app-args'))}
            >
              {editingId
                ? t('pages.pamConnections.entryDialog.save')
                : t('pages.pamConnections.entryDialog.create')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {accessFor && (
        <PamEntryAccessDialog entry={accessFor} onOpenChange={(open) => { if (!open) setAccessFor(null) }} />
      )}

      {/* Connection path explainer: the launch chain with this entry's real config */}
      <Dialog open={!!pathEntry} onOpenChange={(o) => { if (!o) setPathEntry(null) }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t('pages.pamConnections.pathDialog.title', { name: pathEntry?.name ?? '' })}
            </DialogTitle>
          </DialogHeader>
          {pathEntry && (
            <div>
              {connectionPathSteps(pathEntry, requireZTNA).map((step, i, arr) => {
                const StepIcon = step.icon
                return (
                  <div key={i} className="flex gap-3">
                    <div className="flex flex-col items-center">
                      <div className="rounded-full border p-1.5 bg-muted/40">
                        <StepIcon className="h-4 w-4 text-muted-foreground" />
                      </div>
                      {i < arr.length - 1 && <div className="w-px flex-1 bg-border my-1" />}
                    </div>
                    <div className="pb-4 min-w-0">
                      <p className="text-sm font-medium">{step.title}</p>
                      <p className="text-xs text-muted-foreground">{step.desc}</p>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* New folder dialog */}
      <Dialog open={showFolderDialog} onOpenChange={setShowFolderDialog}>
        <DialogContent>
          <DialogHeader><DialogTitle>{t('pages.pamConnections.folderDialog.title')}</DialogTitle></DialogHeader>
          <Input value={folderName} onChange={(e) => setFolderName(e.target.value)} placeholder={t('pages.pamConnections.folderDialog.placeholder')} />
          {selectedFolder && <p className="text-xs text-muted-foreground">{t('pages.pamConnections.folderDialog.underSelected')}</p>}
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowFolderDialog(false)}>{t('common.cancel')}</Button>
            <Button onClick={() => createFolder.mutate()} disabled={!folderName || createFolder.isPending}>
              {t('pages.pamConnections.folderDialog.create')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* RDM import dialog */}
      <Dialog open={showImport} onOpenChange={setShowImport}>
        <DialogContent className="max-w-2xl">
          <DialogHeader><DialogTitle>{t('pages.pamConnections.importDialog.title')}</DialogTitle></DialogHeader>
          {importResult ? (
            <div className="space-y-3">
              <div className="flex items-center gap-2 text-green-600"><ShieldCheck className="h-5 w-5" /> {t('pages.pamConnections.importDialog.complete')}</div>
              <div className="grid grid-cols-3 gap-3 text-center">
                <Card><CardContent className="py-3"><div className="text-2xl font-bold">{importResult.entries_created}</div><div className="text-xs text-muted-foreground">{t('pages.pamConnections.importDialog.entries')}</div></CardContent></Card>
                <Card><CardContent className="py-3"><div className="text-2xl font-bold">{importResult.folders_created}</div><div className="text-xs text-muted-foreground">{t('pages.pamConnections.importDialog.folders')}</div></CardContent></Card>
                <Card><CardContent className="py-3"><div className="text-2xl font-bold">{importResult.secrets_stored}</div><div className="text-xs text-muted-foreground">{t('pages.pamConnections.importDialog.secrets')}</div></CardContent></Card>
              </div>
              {Object.keys(importResult.by_type).length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {Object.entries(importResult.by_type).map(([t, n]) => (
                    <Badge key={t} variant="outline">{t}: {n}</Badge>
                  ))}
                </div>
              )}
              {importResult.skipped.length > 0 && (
                <div className="text-xs text-muted-foreground">
                  {t('pages.pamConnections.importDialog.skipped', {
                    count: importResult.skipped.length,
                    names: importResult.skipped.slice(0, 5).map((s) => s.name).join(', '),
                  })}
                  {importResult.skipped.length > 5 ? '…' : ''}
                </div>
              )}
              <DialogFooter>
                <Button onClick={() => setShowImport(false)}>{t('pages.pamConnections.importDialog.done')}</Button>
              </DialogFooter>
            </div>
          ) : (
            <div className="space-y-3">
              <p className="text-sm text-muted-foreground">
                {t('pages.pamConnections.importDialog.instructionsBefore')}
                <strong>{t('pages.pamConnections.importDialog.instructionsExport')}</strong>
                {t('pages.pamConnections.importDialog.instructionsMiddle')}
                <strong>{t('pages.pamConnections.importDialog.instructionsFormat')}</strong>
                {t('pages.pamConnections.importDialog.instructionsAfter')}
              </p>
              <div className="space-y-1">
                <Label htmlFor="rdm-import-file">{t('pages.pamConnections.importDialog.file')}</Label>
                <Input
                  id="rdm-import-file"
                  type="file"
                  accept=".rdm,.xml,.json,text/xml,application/json"
                  onChange={async (e) => {
                    const file = e.target.files?.[0]
                    if (file) setImportData(await readFileText(file))
                  }}
                />
                {importData && (
                  <p className="text-xs text-muted-foreground">
                    {t('pages.pamConnections.importDialog.loaded', { kb: Math.max(1, Math.round(importData.length / 1024)) })}
                  </p>
                )}
              </div>
              <Textarea
                value={importData}
                onChange={(e) => setImportData(e.target.value)}
                placeholder={t('pages.pamConnections.importDialog.placeholder')}
                rows={6}
                className="font-mono text-xs"
              />
              <DialogFooter>
                <Button variant="outline" onClick={() => setShowImport(false)}>{t('common.cancel')}</Button>
                <Button onClick={() => runImport.mutate()} disabled={!importData || runImport.isPending}>
                  <Upload className="h-4 w-4 mr-1" /> {t('pages.pamConnections.importDialog.submit')}
                </Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Reveal dialog */}
      <Dialog open={!!revealFor} onOpenChange={(o) => { if (!o) { clearRevealed(); setRevealFor(null) } }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t('pages.pamConnections.revealDialog.title', { name: revealFor?.name ?? '' })}
            </DialogTitle>
          </DialogHeader>
          {revealedValue === null ? (
            <div className="space-y-3">
              <p className="text-sm text-muted-foreground">{t('pages.pamConnections.revealDialog.audited')}</p>
              <p className="text-sm text-muted-foreground" data-testid="pam-reveal-audit">{t('pamClarity.revealAudit', { seconds: 30 })}</p>
              <a href={PAM_GUIDE_URL} target="_blank" rel="noreferrer" className="text-sm text-primary hover:underline">{t('pamClarity.howItWorks')}</a>
              <Textarea value={revealReason} onChange={(e) => setRevealReason(e.target.value)} placeholder={t('pages.pamConnections.revealDialog.reasonPlaceholder')} rows={2} />
              <DialogFooter>
                <Button variant="outline" onClick={() => { clearRevealed(); setRevealFor(null) }}>
                  {t('common.cancel')}
                </Button>
                <Button onClick={() => reveal.mutate()} disabled={!revealReason || reveal.isPending}>
                  <Eye className="h-4 w-4 mr-1" /> {t('pages.pamConnections.revealDialog.submit')}
                </Button>
              </DialogFooter>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <Input aria-label={t('common.revealedValue')} readOnly value={revealedValue} className="font-mono" />
                <Button size="sm" variant="outline" onClick={async () => {
                  const ok = await copyWithWarning(revealedValue)
                  if (ok) {
                    toast({ title: t('common.copied'), description: t('pages.pamConnections.toasts.copied') })
                  } else {
                    toast({
                      title: t('pages.pamConnections.toasts.copyFailedTitle'),
                      description: t('pages.pamConnections.toasts.copyFailed'),
                      variant: 'destructive',
                    })
                  }
                }}>
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
              <DialogFooter>
                <Button onClick={() => { clearRevealed(); setRevealFor(null) }}>{t('common.close')}</Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Request access dialog */}
      <Dialog open={!!requestFor} onOpenChange={(o) => { if (!o) setRequestFor(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t('pages.pamConnections.requestDialog.title', { name: requestFor?.name ?? '' })}
            </DialogTitle>
          </DialogHeader>
          <Textarea value={requestReason} onChange={(e) => setRequestReason(e.target.value)} placeholder={t('pages.pamConnections.requestDialog.reasonPlaceholder')} rows={3} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRequestFor(null)}>{t('common.cancel')}</Button>
            <Button onClick={() => requestAccess.mutate()} disabled={requestAccess.isPending}>
              <Send className="h-4 w-4 mr-1" /> {t('pages.pamConnections.requestDialog.submit')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete confirm */}
      <AlertDialog open={!!deleteEntry} onOpenChange={(o) => { if (!o) setDeleteEntry(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('pages.pamConnections.confirmDelete.title', { name: deleteEntry?.name ?? '' })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('pages.pamConnections.confirmDelete.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={() => deleteEntry && del.mutate(deleteEntry.id)}>
              {t('common.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {sessionNotice}
      <ModerationWaitDialog
        entry={waitingFor}
        onClose={() => setWaitingFor(null)}
        onConnect={(e) => connect.mutate(e)}
      />

      {/* Clientless in-browser SSH terminal (wasm-ssh renderer). */}
      <Dialog open={!!terminalEntry} onOpenChange={(o) => { if (!o) setTerminalEntry(null) }}>
        <DialogContent className="max-w-4xl p-0 overflow-hidden">
          {terminalEntry && (
            <TerminalSession
              entryId={terminalEntry.id}
              entryName={terminalEntry.name}
              onClose={() => setTerminalEntry(null)}
            />
          )}
        </DialogContent>
      </Dialog>

    </div>
  )
}

// The rotation state of an entry's vaulted secret, at a glance.
function RotationChip({ policy }: { policy?: VaultRotationPolicy }) {
  const { t } = useTranslation()
  if (!policy || !policy.enabled) {
    return <Badge variant="outline" className="text-muted-foreground">{t('pages.pamConnections.rotation.notRotated')}</Badge>
  }
  if (policy.last_status === 'failed') {
    return <Badge className="bg-red-100 text-red-800">{t('pages.pamConnections.rotation.failed')}</Badge>
  }
  const hours = Math.max(1, Math.round(policy.interval_seconds / 3600))
  const label = policy.interval_seconds === 0
    ? t('pages.pamConnections.rotation.manual')
    : t('pages.pamConnections.rotation.every', { hours })
  const last = policy.last_run_at && policy.last_status === 'succeeded'
    ? ` · ${t('pages.pamConnections.rotation.lastOk', {
        time: new Date(policy.last_run_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      })}`
    : ''
  return <Badge className="bg-green-100 text-green-800">{label}{last}</Badge>
}
