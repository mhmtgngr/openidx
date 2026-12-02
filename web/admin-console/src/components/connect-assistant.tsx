import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, CircleHelp, Info, MinusCircle, Navigation, XCircle } from 'lucide-react'
import { Badge } from './ui/badge'
import { Button } from './ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Input } from './ui/input'
import { api, type PamConnectResult } from '../lib/api'
import { openPamSessionWindow } from '../lib/pam-session-handoff'
import { useWaitForReport } from '../lib/wait-for-report'

/**
 * "Where do you want to go?" — the connect assistant without a model. The
 * person types a name; the server finds it on their own map, walks the
 * diagnosis ladder for it, and makes the card whose button opens it. Every
 * button calls the endpoint a plain click calls, with the person's own
 * session; the card only ties the click to the offer (X-Assist-Intent).
 */

interface Destination {
  id: string
  name: string
  kind: string
  group: string[]
  reach: string
  status: 'ready' | 'request_access' | 'unavailable' | string
  score: number
}

interface DestinationGroup {
  path: string[]
  count: number
  ready: number
}

interface DestinationsResponse {
  matches: Destination[]
  groups?: DestinationGroup[]
  total_visible: number
}

type RungState = 'pass' | 'fail' | 'skipped' | 'unknown' | 'advisory'

interface Rung {
  stage: string
  state: RungState
  causes: string[]
}

/** The device an answer was judged for, and when it last reported. */
interface JudgedDevice {
  agent_id?: string
  device_name?: string
  reported_at?: string
}

interface TargetDiagnosis extends JudgedDevice {
  target: { id: string; name: string }
  first_failing_stage: string
  verdict: { healthy: boolean; ladder: Rung[] }
}

interface GroupDiagnosis {
  group: { path: string[]; count: number; ready: number; truncated: boolean }
  device: JudgedDevice & { ladder: Rung[] }
  targets: { id: string; name: string; first_failing_stage: string; causes: string[] }[]
}

interface AssistCard {
  intent_id: string
  kind: 'connect' | 'request_access'
  target_id: string
  name: string
  action: { method: 'POST' | 'GET'; path?: string; url?: string }
}

const RUNG_ICON: Record<RungState, typeof CheckCircle2> = {
  pass: CheckCircle2,
  fail: XCircle,
  skipped: MinusCircle,
  unknown: CircleHelp,
  advisory: Info,
}

const RUNG_TONE: Record<RungState, string> = {
  pass: 'text-green-600',
  fail: 'text-destructive',
  skipped: 'text-muted-foreground',
  unknown: 'text-muted-foreground',
  advisory: 'text-amber-600',
}

/** The words for a cause, or none for a code this build does not know. */
function useCauseTitle() {
  const { t, i18n } = useTranslation()
  return (code: string) => {
    const key = `diagnose.cause.${code}.title`
    return i18n.exists(key) ? t(key) : t('diagnose.cause.UNKNOWN.title')
  }
}

function Ladder({ ladder, label }: { ladder: Rung[]; label: string }) {
  const { t } = useTranslation()
  const causeTitle = useCauseTitle()
  return (
    <ul aria-label={label} className="space-y-1 text-sm">
      {ladder.map((r) => {
        const Icon = RUNG_ICON[r.state] ?? CircleHelp
        const stage = t(`diagnose.stage.${r.stage}`)
        return (
          <li key={r.stage} className="flex items-start gap-2">
            <Icon
              className={`h-4 w-4 mt-0.5 shrink-0 ${RUNG_TONE[r.state] ?? ''}`}
              aria-label={`${stage}: ${t(`connectAssistant.state.${r.state}`)}`}
              role="img"
            />
            <span>
              <span className="font-medium">{stage}</span>
              {(r.state === 'fail' || r.state === 'advisory') && r.causes.length > 0 && (
                <span className="text-muted-foreground"> — {causeTitle(r.causes[0])}</span>
              )}
            </span>
          </li>
        )
      })}
    </ul>
  )
}

/** Whether the device failed a security check: the one thing a fresh report can fix. */
function postureFails(ladder: Rung[] | undefined): boolean {
  return Boolean(ladder?.some((r) => r.stage === 'device_trust' && r.state === 'fail' && r.causes?.includes('POSTURE_FAIL')))
}

/**
 * "Check <device> again", under a ladder whose device failed a security
 * check: it waits for the device's next report (useWaitForReport) and the
 * caller shows the answer from it.
 */
function RecheckDevice({ device, wait, ask }: {
  device: JudgedDevice
  wait: { waiting: boolean; noReport: boolean; failed: boolean }
  ask: () => void
}) {
  const { t } = useTranslation()
  return (
    <div className="space-y-1">
      <Button size="sm" variant="outline" disabled={wait.waiting} onClick={ask}>
        {device.device_name ? t('connectAssistant.recheck', { device: device.device_name }) : t('diagnose.recheck.button')}
      </Button>
      {wait.waiting && <p role="status" className="text-xs text-muted-foreground">{t('diagnose.recheck.waiting')}</p>}
      {wait.noReport && <p role="alert" className="text-xs text-muted-foreground">{t('diagnose.recheck.noReport')}</p>}
      {wait.failed && <p role="alert" className="text-sm text-destructive">{t('connectAssistant.checkFailed')}</p>}
    </div>
  )
}

/**
 * Opens an address in a new tab only when it is http or https. A card's URL
 * and a website entry's come from what an administrator typed or imported; a
 * javascript: or data: address must never run.
 */
function openHttpUrl(u: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(u, window.location.origin)
  } catch {
    return false
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false
  window.open(parsed.href, '_blank', 'noopener,noreferrer')
  return true
}

function errorStatus(e: unknown): number | undefined {
  return (e as { response?: { status?: number } })?.response?.status
}

function PlaceRow({ place }: { place: Destination }) {
  const { t } = useTranslation()
  const [note, setNote] = useState<string | null>(null)
  const [asked, setDiag] = useState<TargetDiagnosis | null>(null)
  const recheck = useWaitForReport<TargetDiagnosis>()
  const diag = recheck.result ?? asked
  const kind = place.status === 'request_access' ? 'request_access' : 'connect'
  const entryId = place.id.startsWith('pam:') ? place.id.slice(4) : null

  const explain = useMutation({
    mutationFn: () => api.post<TargetDiagnosis>('/api/v1/access/my/diagnose/target', { target: place.id }),
    onSuccess: (d) => setDiag(d),
    onError: () => setNote(t('connectAssistant.checkFailed')),
  })

  const act = useMutation({
    mutationFn: async () => {
      // Ask for the card; without one (cards not shown here, or switched off)
      // a privileged entry still opens with a plain click.
      let card: AssistCard | undefined
      try {
        const res = await api.post<{ cards: AssistCard[] }>('/api/v1/access/my/assist/cards', { target: place.id, kind })
        card = res?.cards?.[0]
      } catch (e) {
        if (errorStatus(e) !== 404) throw e
      }
      if (card?.action.method === 'GET' && card.action.url) {
        return openHttpUrl(card.action.url) ? 'opened' : 'unsafe'
      }
      const path = card?.action.path ?? (entryId ? `/api/v1/access/pam/entries/${entryId}/${kind === 'connect' ? 'connect' : 'request'}` : null)
      if (!path) return 'elsewhere'
      const cfg = card ? { headers: { 'X-Assist-Intent': card.intent_id } } : undefined
      if (kind === 'request_access') {
        await api.post(path, { reason: t('connectAssistant.requestReason') }, cfg)
        return 'requested'
      }
      const res = await api.post<PamConnectResult>(path, {}, cfg)
      if (res?.launch_type === 'url' && res.url) {
        return openHttpUrl(res.url) ? 'opened' : 'unsafe'
      }
      return openPamSessionWindow(res, place.name) ? 'opened' : 'nothing'
    },
    onSuccess: (r) => setNote(
      r === 'requested' ? t('connectAssistant.requested')
        : r === 'elsewhere' ? t('connectAssistant.openFromList')
          : r === 'unsafe' ? t('connectAssistant.unsafeAddress')
          : r === 'nothing' ? t('connectAssistant.nothingToOpen') : null,
    ),
    onError: (e) => setNote(errorStatus(e) === 409 ? t('connectAssistant.cardExpired')
      : errorStatus(e) === 429 ? t('connectAssistant.tooMany') : t('connectAssistant.actionFailed')),
  })

  return (
    <li className="rounded-md border p-3 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{place.name}</span>
        {place.group.length > 0 && <span className="text-xs text-muted-foreground">{place.group.join(' / ')}</span>}
        <Badge variant={place.status === 'ready' ? 'default' : 'secondary'}>
          {t(`connectAssistant.status.${place.status}`, { defaultValue: place.status })}
        </Badge>
        <div className="ml-auto flex gap-2">
          <Button
            size="sm" variant="outline" disabled={explain.isPending}
            aria-label={t('connectAssistant.whyFor', { name: place.name })}
            onClick={() => { setNote(null); recheck.clear(); explain.mutate() }}
          >
            {t('connectAssistant.why')}
          </Button>
          {place.status !== 'unavailable' && (
            <Button
              size="sm" disabled={act.isPending}
              aria-label={t(kind === 'connect' ? 'connectAssistant.connectTo' : 'connectAssistant.requestFor', { name: place.name })}
              onClick={() => { setNote(null); act.mutate() }}
            >
              {t(kind === 'connect' ? 'connectAssistant.connect' : 'connectAssistant.request')}
            </Button>
          )}
        </div>
      </div>
      {diag && <Ladder ladder={diag.verdict.ladder ?? []} label={t('connectAssistant.checksFor', { name: place.name })} />}
      {diag?.agent_id && postureFails(diag.verdict.ladder) && (
        <RecheckDevice
          device={diag}
          wait={recheck}
          ask={() => {
            const agent = diag.agent_id!
            recheck.start(diag.reported_at, () =>
              api.post<TargetDiagnosis>('/api/v1/access/my/diagnose/target', { target: place.id, agent_id: agent }))
          }}
        />
      )}
      {note && <p className="text-sm text-muted-foreground" role="status">{note}</p>}
    </li>
  )
}

function FolderRow({ folder }: { folder: DestinationGroup }) {
  const { t } = useTranslation()
  const causeTitle = useCauseTitle()
  const name = folder.path.join(' / ')
  const [asked, setDiag] = useState<GroupDiagnosis | null>(null)
  const recheck = useWaitForReport<GroupDiagnosis & { reported_at?: string }>()
  const diag = recheck.result ?? asked
  const [note, setNote] = useState<string | null>(null)
  const check = useMutation({
    mutationFn: () => api.post<GroupDiagnosis>('/api/v1/access/my/diagnose/target', { group: folder.path }),
    onSuccess: (d) => setDiag(d),
    onError: () => setNote(t('connectAssistant.checkFailed')),
  })
  const opens = diag?.targets.filter((x) => !x.first_failing_stage) ?? []
  const blocked = diag?.targets.filter((x) => x.first_failing_stage) ?? []
  return (
    <li className="rounded-md border p-3 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{name}</span>
        <span className="text-xs text-muted-foreground">{t('connectAssistant.readyOf', { ready: folder.ready, count: folder.count })}</span>
        <Button
          size="sm" variant="outline" className="ml-auto" disabled={check.isPending}
          aria-label={t('connectAssistant.checkFolder', { name })}
          onClick={() => { setNote(null); recheck.clear(); check.mutate() }}
        >
          {t('connectAssistant.why')}
        </Button>
      </div>
      {diag && (
        <div className="space-y-2">
          <Ladder ladder={diag.device.ladder} label={t('connectAssistant.deviceChecks')} />
          {diag.device.agent_id && postureFails(diag.device.ladder) && (
            <RecheckDevice
              device={diag.device}
              wait={recheck}
              ask={() => {
                const agent = diag.device.agent_id!
                // The folder's answer says when the device reported inside "device".
                recheck.start(diag.device.reported_at, async () => {
                  const next = await api.post<GroupDiagnosis>('/api/v1/access/my/diagnose/target', { group: folder.path, agent_id: agent })
                  return { ...next, reported_at: next.device?.reported_at }
                })
              }}
            />
          )}
          {diag.targets.length > 0 && (
            <>
              <p className="text-sm">{t('connectAssistant.placesOpen', { count: opens.length })}</p>
              {blocked.length > 0 && (
                <ul className="text-sm space-y-1">
                  {blocked.map((x) => (
                    <li key={x.id}>
                      <span className="font-medium">{x.name}</span>
                      <span className="text-muted-foreground">
                        {' — '}{t(`diagnose.stage.${x.first_failing_stage}`)}
                        {x.causes[0] ? `: ${causeTitle(x.causes[0])}` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
          {diag.group.truncated && <p className="text-xs text-muted-foreground">{t('connectAssistant.truncated')}</p>}
        </div>
      )}
      {note && <p className="text-sm text-muted-foreground" role="status">{note}</p>}
    </li>
  )
}

/** Asks IT for an application the map does not have, in the person's own words. */
function AskForApp({ initialName }: { initialName: string }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState(initialName)
  const [url, setUrl] = useState('')
  const [reason, setReason] = useState('')
  const send = useMutation({
    mutationFn: () => api.post('/api/v1/access/my/app-requests', { name: name.trim(), url: url.trim(), reason: reason.trim() }),
  })
  if (send.isSuccess) return <p className="text-sm" role="status">{t('connectAssistant.askSent')}</p>
  if (!open) {
    return <Button size="sm" variant="outline" onClick={() => setOpen(true)}>{t('connectAssistant.askIT')}</Button>
  }
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault()
        if (name.trim().length >= 2 && !send.isPending) send.mutate()
      }}
    >
      <Input aria-label={t('connectAssistant.askName')} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
      <Input aria-label={t('connectAssistant.askUrl')} placeholder="https://" value={url} maxLength={500} onChange={(e) => setUrl(e.target.value)} />
      <Input aria-label={t('connectAssistant.askReason')} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />
      <Button type="submit" size="sm" disabled={send.isPending || name.trim().length < 2}>{t('connectAssistant.askSend')}</Button>
      {send.isError && (
        <p className="text-sm text-destructive" role="status">
          {errorStatus(send.error) === 429 ? t('connectAssistant.askTooMany') : t('connectAssistant.askFailed')}
        </p>
      )}
    </form>
  )
}

/** autoFocus puts the cursor in the box: the tray's "Where do you want to go?" opens the page that way. */
export function ConnectAssistant({ autoFocus = false }: { autoFocus?: boolean } = {}) {
  const { t } = useTranslation()
  const [text, setText] = useState('')
  const find = useMutation({
    mutationFn: (q: string) => api.get<DestinationsResponse>(`/api/v1/access/my/destinations?q=${encodeURIComponent(q)}`),
  })
  const res = find.data
  const empty = res && res.matches.length === 0 && !(res.groups?.length)

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-lg">
          <Navigation className="h-5 w-5" />
          {t('connectAssistant.title')}
        </CardTitle>
        <CardDescription>{t('connectAssistant.description')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            const q = text.trim()
            if (q && !find.isPending) find.mutate(q)
          }}
        >
          <Input
            autoFocus={autoFocus}
            aria-label={t('connectAssistant.ask')}
            placeholder={t('connectAssistant.placeholder')}
            value={text}
            maxLength={200}
            onChange={(e) => setText(e.target.value)}
          />
          <Button type="submit" disabled={find.isPending || !text.trim()}>{t('connectAssistant.find')}</Button>
        </form>
        {find.isError && <p className="text-sm text-destructive" role="status">{t('connectAssistant.findFailed')}</p>}
        {empty && (
          <div className="space-y-2">
            <p className="text-sm text-muted-foreground" role="status">{t('connectAssistant.notFound')}</p>
            <AskForApp key={find.variables} initialName={find.variables ?? ''} />
          </div>
        )}
        {res && !empty && (
          <ul className="space-y-2">
            {res.groups?.map((g) => <FolderRow key={g.path.join('/')} folder={g} />)}
            {res.matches.map((m) => <PlaceRow key={m.id} place={m} />)}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
