import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Badge } from './ui/badge'
import { Button } from './ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Input } from './ui/input'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'

interface Requester { user_id: string; username: string; reason: string; at: string }

interface AppRequest {
  id: string
  name: string
  url?: string
  status: 'pending' | 'applied' | 'rejected' | 'expired' | string
  requester_count: number
  requesters: Requester[]
  requested_at: string
  outcome: { note?: string; application_name?: string }
}

interface AppRef { id: string; name: string }

/**
 * Applications people asked for that their map did not have. What they typed
 * (the name, an address, a reason) is shown as text, never as a link: an
 * operator opens an address by copying it, on purpose. Resolving closes the
 * request with the application that answers it; rejecting turns it down with
 * a note. Every requester sees the outcome.
 */
export function AppRequestsSection() {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const queue = useQuery({
    queryKey: ['app-requests'],
    queryFn: () => api.get<{ requests: AppRequest[] }>('/api/v1/access/app-requests'),
  })
  const apps = useQuery({
    queryKey: ['app-requests-applications'],
    queryFn: async () => {
      const res = await api.get<AppRef[] | { applications: AppRef[] }>('/api/v1/applications?limit=200')
      return Array.isArray(res) ? res : res?.applications ?? []
    },
    enabled: queue.isSuccess,
  })
  const [notes, setNotes] = useState<Record<string, string>>({})
  const [picked, setPicked] = useState<Record<string, string>>({})

  const decide = useMutation({
    mutationFn: (v: { id: string; action: 'resolve' | 'reject' }) =>
      api.post(`/api/v1/access/app-requests/${v.id}/decide`, v.action === 'resolve'
        ? { action: 'resolve', application_id: picked[v.id], note: notes[v.id] ?? '' }
        : { action: 'reject', note: notes[v.id] ?? '' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['app-requests'] })
      toast({ title: t('appRequests.decided') })
    },
    onError: () => toast({ title: t('appRequests.decideFailed'), variant: 'destructive' }),
  })

  if (!queue.isSuccess) return null
  const requests = queue.data?.requests ?? []

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-lg">{t('appRequests.title')}</CardTitle>
        <CardDescription>{t('appRequests.description')}</CardDescription>
      </CardHeader>
      <CardContent>
        {requests.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('appRequests.empty')}</p>
        ) : (
          <ul className="space-y-3">
            {requests.map((r) => (
              <li key={r.id} className="rounded-md border p-3 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{r.name}</span>
                  <Badge variant={r.status === 'pending' ? 'default' : 'secondary'}>
                    {t(`appRequests.status.${r.status}`, { defaultValue: r.status })}
                  </Badge>
                  <span className="text-xs text-muted-foreground">{t('appRequests.asked', { count: r.requester_count })}</span>
                </div>
                {r.url && <p className="text-xs font-mono break-all text-muted-foreground">{r.url}</p>}
                <ul className="text-sm text-muted-foreground">
                  {r.requesters.map((q) => (
                    <li key={q.user_id + q.at}>{q.reason ? `${q.username || q.user_id}: ${q.reason}` : (q.username || q.user_id)}</li>
                  ))}
                </ul>
                {r.status === 'pending' ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label={t('appRequests.applicationFor', { name: r.name })}
                      className="h-9 rounded-md border bg-background px-2 text-sm"
                      value={picked[r.id] ?? ''}
                      onChange={(e) => setPicked((cur) => ({ ...cur, [r.id]: e.target.value }))}
                    >
                      <option value="">{t('appRequests.pickApplication')}</option>
                      {(apps.data ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                    </select>
                    <Input
                      className="max-w-xs"
                      aria-label={t('appRequests.noteFor', { name: r.name })}
                      placeholder={t('appRequests.notePlaceholder')}
                      maxLength={500}
                      value={notes[r.id] ?? ''}
                      onChange={(e) => setNotes((cur) => ({ ...cur, [r.id]: e.target.value }))}
                    />
                    <Button
                      size="sm" disabled={!picked[r.id] || decide.isPending}
                      aria-label={t('appRequests.resolveFor', { name: r.name })}
                      onClick={() => decide.mutate({ id: r.id, action: 'resolve' })}
                    >
                      {t('appRequests.resolve')}
                    </Button>
                    <Button
                      size="sm" variant="outline" disabled={decide.isPending}
                      aria-label={t('appRequests.rejectFor', { name: r.name })}
                      onClick={() => decide.mutate({ id: r.id, action: 'reject' })}
                    >
                      {t('appRequests.reject')}
                    </Button>
                  </div>
                ) : (
                  (r.outcome?.application_name || r.outcome?.note) && (
                    <p className="text-sm">
                      {r.outcome.application_name && t('appRequests.resolvedWith', { name: r.outcome.application_name })}
                      {r.outcome.note && ` ${r.outcome.note}`}
                    </p>
                  )
                )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
