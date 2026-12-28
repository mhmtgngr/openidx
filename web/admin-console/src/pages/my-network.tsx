import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  AppWindow,
  ArrowRight,
  Check,
  Database,
  Globe,
  Loader2,
  Monitor,
  Search,
  Send,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { api, type PamConnectResult } from '../lib/api'
import { openPamSessionWindow } from '../lib/pam-session-handoff'
import { useToast } from '../hooks/use-toast'
import { QueryError } from '../components/query-error'
import { MyAppsSection } from '../components/my-apps-section'
import { MyWindowsAppsSection } from '../components/my-windows-apps-section'
import { QuickLinksSection } from '../components/quick-links-section'
import { MyPrivilegedAccessSection } from '../components/my-privileged-access-section'
import { ConnectAssistant } from '../components/connect-assistant'

// The user-facing contract. It deliberately describes a journey (from -> to on a
// port) and one action; nothing about how the connection is carried underneath.
interface ResourceAction {
  label: string
  kind: 'open_url' | 'broker_connect' | 'request' | 'request_page' | 'none'
  url?: string
  target?: string
}

interface MyResource {
  id: string
  name: string
  kind: 'web' | 'remote_desktop' | 'ssh' | 'database'
  from: string
  to: string
  port: number
  how: 'browser' | 'broker' | 'agent'
  status: 'ready' | 'request_access' | 'needs_setup'
  action: ResourceAction
  note?: string
}

interface MyResourcesResponse {
  resources: MyResource[]
  summary: { total: number; ready: number }
}

// Zero-trust (OpenZiti) apps the caller can reach over the network. These open
// through the OpenIDX agent or a clientless BrowZer session rather than in this
// browser directly, so they get their own section.
interface MyZitiService {
  name: string
  description?: string
  host?: string
  port?: number
  protocol?: string
}

interface MyZitiServicesResponse {
  linked: boolean
  enrolled: boolean
  services: MyZitiService[]
}

const KIND_META: Record<MyResource['kind'], { icon: typeof Globe; labelKey: string }> = {
  web: { icon: Globe, labelKey: 'pages.myNetwork.kinds.web' },
  remote_desktop: { icon: Monitor, labelKey: 'pages.myNetwork.kinds.remoteDesktop' },
  ssh: { icon: Terminal, labelKey: 'pages.myNetwork.kinds.ssh' },
  database: { icon: Database, labelKey: 'pages.myNetwork.kinds.database' },
}

const STATUS_META: Record<
  MyResource['status'],
  { labelKey: string; variant: 'default' | 'secondary' | 'outline' }
> = {
  ready: { labelKey: 'pages.myNetwork.statuses.ready', variant: 'default' },
  request_access: { labelKey: 'pages.myNetwork.statuses.requestAccess', variant: 'secondary' },
  needs_setup: { labelKey: 'pages.myNetwork.statuses.needsSetup', variant: 'outline' },
}

export function MyNetworkPage() {
  const { t } = useTranslation()
  const { toast } = useToast()
  const [search, setSearch] = useState('')
  const [busyId, setBusyId] = useState<string | null>(null)
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['my-network-resources'],
    queryFn: () => api.get<MyResourcesResponse>('/api/v1/access/my/resources'),
  })

  const { data: ziti } = useQuery({
    queryKey: ['my-ziti-services'],
    queryFn: () => api.get<MyZitiServicesResponse>('/api/v1/access/my/ziti/services'),
  })
  const zitiServices = ziti?.services ?? []

  // Opens the session in a new tab. Used for anything the session broker renders.
  const connectMutation = useMutation({
    mutationFn: (entryId: string) =>
      api.post<PamConnectResult>(`/api/v1/access/pam/entries/${entryId}/connect`),
    onSuccess: (res, entryId) => {
      setBusyId(null)
      const name = data?.resources.find((r) => (r.action.target || r.id) === entryId)?.name ?? ''
      if (!openPamSessionWindow(res, name)) {
        toast({
          title: t('pages.myNetwork.toasts.connectFailed'),
          description: t('pages.myNetwork.toasts.connectFailedHint'),
          variant: 'destructive',
        })
      }
      // The launch may have spent an approval.
      refetch()
    },
    onError: (error: Error) => {
      setBusyId(null)
      toast({
        title: t('pages.myNetwork.toasts.connectFailed'),
        description: error.message || t('pages.myNetwork.toasts.connectFailedHint'),
        variant: 'destructive',
      })
    },
  })

  const requestMutation = useMutation({
    mutationFn: (entryId: string) =>
      api.post(`/api/v1/access/pam/entries/${entryId}/request`, {
        reason: 'Requested from My Network',
      }),
    onSuccess: () => {
      setBusyId(null)
      toast({
        title: t('pages.myNetwork.toasts.requestSent'),
        description: t('pages.myNetwork.toasts.requestSentHint'),
      })
      refetch()
    },
    onError: (error: Error) => {
      setBusyId(null)
      toast({
        title: t('pages.myNetwork.toasts.requestFailed'),
        description: error.message || t('pages.myNetwork.toasts.requestFailedHint'),
        variant: 'destructive',
      })
    },
  })

  const runAction = (r: MyResource) => {
    setBusyId(r.id)
    switch (r.action.kind) {
      case 'open_url':
        setBusyId(null)
        if (r.action.url) window.open(r.action.url, '_blank')
        break
      case 'request_page':
        navigate('/access-requests')
        break
      case 'none':
        setBusyId(null)
        break
      case 'broker_connect':
        connectMutation.mutate(r.action.target || r.id)
        break
      case 'request':
        requestMutation.mutate(r.action.target || r.id)
        break
    }
  }

  const resources = data?.resources || []
  const term = search.trim().toLowerCase()
  const shown = term
    ? resources.filter(
        (r) =>
          r.name.toLowerCase().includes(term) ||
          r.to.toLowerCase().includes(term) ||
          (KIND_META[r.kind] && t(KIND_META[r.kind].labelKey).toLowerCase().includes(term))
      )
    : resources

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">{t('nav.items.myAppsNetwork')}</h1>
        <p className="text-muted-foreground">{t('pages.myNetwork.subtitle')}</p>
      </div>

      {/* Where do you want to go: finds a place on the person's own map, says
          why it does not open, and opens it through the normal endpoints. */}
      <ConnectAssistant autoFocus={searchParams.get('assist') === '1'} />

      {/* One search box filters both the apps section and the network resources. */}
      <div className="relative max-w-md">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
        <Input
          className="pl-10"
          placeholder={t('pages.myNetwork.searchPlaceholder')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      {/* Sign in (SSO apps), launch (Windows apps), shortcuts (quick links) —
          each self-hides when the user has none, so the page never shows empty
          blocks. Then the network resources below. */}
      <MyAppsSection search={search} />
      <MyWindowsAppsSection search={search} />
      <QuickLinksSection search={search} />

      {/* Connect to servers, databases, web + zero-trust over the network. */}
      <div>
        <h2 className="text-xl font-semibold tracking-tight">{t('pages.myNetwork.connectTitle')}</h2>
        <p className="text-sm text-muted-foreground">{t('pages.myNetwork.connectSubtitle')}</p>
      </div>

      {!isLoading && resources.length > 0 && (
        <div className="flex flex-wrap items-center gap-3">
          <Badge variant="default" className="gap-1">
            <Check className="h-3 w-3" />
            {t('pages.myNetwork.readyCount', { n: data?.summary.ready ?? 0 })}
          </Badge>
          <span className="text-sm text-muted-foreground">
            {t('pages.myNetwork.totalCount', { n: data?.summary.total ?? 0 })}
          </span>
        </div>
      )}

      {isLoading ? (
        <p className="text-center py-12 text-muted-foreground">{t('pages.myNetwork.loading')}</p>
      ) : isError ? (
        <QueryError error={error} resource={t('pages.myNetwork.resourceName')} />
      ) : shown.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center">
            <AppWindow className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
            <p className="text-lg font-medium">
              {resources.length === 0 ? t('pages.myNetwork.emptyTitle') : t('pages.myNetwork.noMatches')}
            </p>
            <p className="text-muted-foreground">
              {resources.length === 0
                ? t('pages.myNetwork.emptyHint')
                : t('pages.myNetwork.noMatchesHint')}
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {shown.map((r) => {
            const meta = KIND_META[r.kind] || KIND_META.web
            const Icon = meta.icon
            const status = STATUS_META[r.status] || STATUS_META.needs_setup
            const busy = busyId === r.id
            return (
              <Card key={r.id} className="flex flex-col">
                <CardHeader className="pb-3">
                  <div className="flex items-start gap-3">
                    <div className="h-10 w-10 rounded-lg bg-blue-100 flex items-center justify-center shrink-0">
                      <Icon className="h-5 w-5 text-primary" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <CardTitle className="text-base truncate">{r.name}</CardTitle>
                      <div className="flex items-center gap-2 mt-1">
                        <Badge variant="outline" className="text-xs">
                          {t(meta.labelKey)}
                        </Badge>
                        <Badge variant={status.variant} className="text-xs">
                          {t(status.labelKey)}
                        </Badge>
                      </div>
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="flex flex-col flex-1 gap-3">
                  {/* The where -> where sentence: the one thing users ask for. */}
                  <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <span>{r.from}</span>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0" />
                    <span className="font-medium text-foreground truncate">
                      {r.to}
                      {r.port ? `:${r.port}` : ''}
                    </span>
                  </div>

                  {r.note && <p className="text-xs text-muted-foreground">{r.note}</p>}

                  {/* Exactly one primary action per resource. */}
                  <Button
                    className="mt-auto w-full"
                    disabled={busy || r.action.kind === 'none'}
                    onClick={() => runAction(r)}
                  >
                    {busy ? (
                      <>
                        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                        {t('pages.myNetwork.working')}
                      </>
                    ) : (
                      <>
                        {r.action.kind === 'request' || r.action.kind === 'request_page' ? (
                          <Send className="mr-2 h-4 w-4" />
                        ) : (
                          <ArrowRight className="mr-2 h-4 w-4" />
                        )}
                        {r.action.label}
                      </>
                    )}
                  </Button>
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}

      {/* Zero-trust apps: reachable OpenZiti services. Shown only when the user
          actually has some, so it never clutters an unenrolled user's view. */}
      {zitiServices.length > 0 && (
        <div className="space-y-3 pt-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-primary" />
            <h2 className="text-xl font-semibold tracking-tight">{t('pages.myNetwork.ziti.title')}</h2>
          </div>
          <p className="text-sm text-muted-foreground">
            {t('pages.myNetwork.ziti.subtitle')}
            {ziti?.enrolled ? '' : t('pages.myNetwork.ziti.enrollSuffix')}.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {zitiServices.map((svc) => (
              <Card key={svc.name} className="flex flex-col">
                <CardHeader className="pb-3">
                  <div className="flex items-start gap-3">
                    <div className="h-10 w-10 rounded-lg bg-green-100 flex items-center justify-center shrink-0">
                      <ShieldCheck className="h-5 w-5 text-green-700" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <CardTitle className="text-base truncate">{svc.name}</CardTitle>
                      {svc.protocol && (
                        <Badge variant="outline" className="text-xs mt-1 uppercase">
                          {svc.protocol}
                        </Badge>
                      )}
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="flex flex-col flex-1 gap-2">
                  {svc.description && (
                    <p className="text-sm text-muted-foreground">{svc.description}</p>
                  )}
                  {svc.host && (
                    <div className="text-sm text-muted-foreground">
                      <span className="font-medium text-foreground">
                        {svc.host}
                        {svc.port ? `:${svc.port}` : ''}
                      </span>
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
        </div>
      )}

      {/* Privileged access — brokered sessions + credential checkouts. Last
          because it's the most advanced; self-hides when the user has none. */}
      <MyPrivilegedAccessSection search={search} limit={3} />
    </div>
  )
}
