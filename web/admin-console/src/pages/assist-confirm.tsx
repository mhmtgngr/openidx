import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from '../components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/ui/card'
import { QueryGateAll } from '../components/query-gate'
import { api, type PamConnectResult } from '../lib/api'
import { openPamSessionWindow } from '../lib/pam-session-handoff'

/**
 * The confirm page of a card an outside AI client prepared (MCP, 7b). The
 * client only sends the person here; the person, signed in as themselves,
 * sees what the card is for (as OpenIDX's own map described it, never as the
 * client did) and which client prepared it, and either confirms — through the
 * endpoint a plain click uses, with the card attached — or cancels.
 */

interface IntentView {
  intent_id: string
  kind: 'connect' | 'request_access' | 'app_request' | string
  target_id: string
  status: 'offered' | 'used' | 'expired' | 'declined' | string
  expires_at: string
  acting_client: string
  acting_client_name: string
  card: {
    name: string
    what: string
    group: string[]
    action: { method: 'POST' | 'GET'; path?: string; url?: string }
    body?: Record<string, string>
  } | null
}

type Outcome = 'done' | 'requested' | 'declined' | 'unsafe' | 'failed' | 'expired'

/** Opens an address only when it is http or https. */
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

export function AssistConfirmPage() {
  const { t } = useTranslation()
  const { id = '' } = useParams<{ id: string }>()
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const view = useQuery({
    queryKey: ['assist-intent', id],
    // A card that is not this person's answers 404, the same as one that never
    // existed: both read as closed (null). Any other failure stays an error and
    // is said as what it is.
    queryFn: async (): Promise<IntentView | null> => {
      try {
        return await api.get<IntentView>(`/api/v1/access/my/assist/intents/${encodeURIComponent(id)}`)
      } catch (e) {
        if (errorStatus(e) === 404) return null
        throw e
      }
    },
    retry: false,
  })
  const intent = view.data
  const card = intent?.card
  const cfg = { headers: { 'X-Assist-Intent': id } }

  const confirm = useMutation({
    mutationFn: async (): Promise<Outcome> => {
      if (!intent || !card) return 'failed'
      if (card.action.method === 'GET') {
        const res = await api.post<{ url: string }>(`/api/v1/access/my/assist/intents/${encodeURIComponent(id)}/open`, {})
        return openHttpUrl(res.url) ? 'done' : 'unsafe'
      }
      const path = card.action.path
      if (!path) return 'failed'
      if (intent.kind === 'request_access') {
        await api.post(path, { reason: card.body?.reason || t('assistConfirm.defaultReason') }, cfg)
        return 'requested'
      }
      if (intent.kind === 'app_request') {
        await api.post(path, { name: card.body?.name ?? '', url: card.body?.url ?? '', reason: card.body?.reason ?? '' }, cfg)
        return 'requested'
      }
      const res = await api.post<PamConnectResult>(path, {}, cfg)
      if (res?.launch_type === 'url' && res.url) return openHttpUrl(res.url) ? 'done' : 'unsafe'
      openPamSessionWindow(res, card.name)
      return 'done'
    },
    onSuccess: setOutcome,
    onError: (e) => setOutcome(errorStatus(e) === 409 ? 'expired' : 'failed'),
  })
  const decline = useMutation({
    mutationFn: () => api.post(`/api/v1/access/my/assist/intents/${encodeURIComponent(id)}/decline`, {}),
    onSuccess: () => setOutcome('declined'),
    onError: (e) => setOutcome(errorStatus(e) === 409 ? 'expired' : 'failed'),
  })

  const closed = (intent && intent.status !== 'offered') || !card
  const busy = confirm.isPending || decline.isPending

  return (
    <div className="mx-auto max-w-xl p-4">
      <Card>
        <CardHeader>
          <CardTitle>{t('assistConfirm.title')}</CardTitle>
          {intent && (
            <CardDescription>
              {t('assistConfirm.preparedBy', { client: intent.acting_client_name || intent.acting_client || t('assistConfirm.unknownClient') })}
            </CardDescription>
          )}
        </CardHeader>
        <CardContent className="space-y-3">
          <QueryGateAll queries={[view]} resource={t('assistConfirm.resource')}>
          {closed && !outcome && (
            <p className="text-sm" role="status">{intent?.status === 'used' ? t('assistConfirm.alreadyDone') : t('assistConfirm.closed')}</p>
          )}
          {intent && card && (
            <div className="space-y-1">
              <p className="text-sm text-muted-foreground">{t(`assistConfirm.kind.${intent.kind}`, { defaultValue: intent.kind })}</p>
              <p className="font-medium">{card.name}</p>
              {intent.kind === 'app_request' && (
                <p className="text-xs text-amber-700">{t('assistConfirm.clientWords')}</p>
              )}
              {card.group.length > 0 && <p className="text-xs text-muted-foreground">{card.group.join(' / ')}</p>}
              {card.body?.url && <p className="text-sm break-all">{card.body.url}</p>}
              {card.body?.reason && (
                <p className="text-sm"><span className="text-muted-foreground">{t('assistConfirm.reason')}: </span>{card.body.reason}</p>
              )}
            </div>
          )}
          {outcome && <p className="text-sm" role="status">{t(`assistConfirm.outcome.${outcome}`)}</p>}
          {!closed && !outcome && (
            <div className="flex gap-2">
              <Button disabled={busy} onClick={() => confirm.mutate()}>{t('assistConfirm.confirm')}</Button>
              <Button variant="outline" disabled={busy} onClick={() => decline.mutate()}>{t('assistConfirm.cancel')}</Button>
            </div>
          )}
          </QueryGateAll>
          <p className="text-xs text-muted-foreground">{t('assistConfirm.note')}</p>
        </CardContent>
      </Card>
    </div>
  )
}
