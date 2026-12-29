import { Fragment, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronRight, Square } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Button } from './ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'
import { api } from '../lib/api'
import { apiErrorText } from '../lib/external-access'
import { useToast } from '../hooks/use-toast'

// VendorWebSessions lists the live web sessions of vendor users through the
// identity-aware proxy, with their recent requests, and ends one. A sponsor
// reads the users they sponsor (GET /api/v1/access/sponsored/web-sessions); an
// administrator reads the organization's (GET /api/v1/access/
// vendor-web-sessions). Nothing renders while there is no session.

export interface VendorWebRequest {
  at: string
  method: string
  path: string
  status?: number
  application: string
  client_ip: string
}

export interface VendorWebSession {
  id: string
  user_id: string
  user: string
  client_ip: string
  started_at: string
  last_active_at: string
  recent_requests: VendorWebRequest[]
}

interface VendorWebSessionList {
  sessions: VendorWebSession[]
  retention_days: number
  requests_kept: number
}

type ApiFailure = { response?: { data?: { error_description?: string } } }

const basePath = (isAdmin: boolean) =>
  `/api/v1/access/${isAdmin ? 'vendor-web-sessions' : 'sponsored/web-sessions'}`

// The page shares this query, to offer the tab to a sponsor whose only work is
// here.
export function useVendorWebSessions(isAdmin: boolean) {
  return useQuery({
    queryKey: ['vendor-web-sessions', isAdmin],
    queryFn: () => api.get<VendorWebSessionList>(basePath(isAdmin)),
    refetchInterval: 10_000,
  })
}

const time = (s: string) => new Date(s).toLocaleString()

export function VendorWebSessions({ isAdmin }: { isAdmin: boolean }) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState<string | null>(null)
  const { data } = useVendorWebSessions(isAdmin)
  const end = useMutation({
    mutationFn: (id: string) => api.post(`${basePath(isAdmin)}/${encodeURIComponent(id)}/end`, {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vendor-web-sessions'] })
      toast({ title: t('common.success'), description: t('components.vendorWebSessions.ended'), variant: 'success' })
    },
    onError: (err) => toast({
      title: t('common.error'),
      // A step-up refusal says what is needed in error_description.
      description: (err as ApiFailure)?.response?.data?.error_description
        || apiErrorText(err, t('components.vendorWebSessions.endFailed')),
      variant: 'destructive',
    }),
  })
  const sessions = data?.sessions ?? []
  if (!data || sessions.length === 0) return null

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('components.vendorWebSessions.title')}</CardTitle>
        <CardDescription>
          {t('components.vendorWebSessions.description', { kept: data.requests_kept })}{' '}
          {data.retention_days > 0
            ? t('components.vendorWebSessions.retention', { days: data.retention_days })
            : t('components.vendorWebSessions.retentionNone')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('components.vendorWebSessions.user')}</TableHead>
              <TableHead>{t('components.vendorWebSessions.started')}</TableHead>
              <TableHead>{t('components.vendorWebSessions.lastActive')}</TableHead>
              <TableHead>{t('components.vendorWebSessions.address')}</TableHead>
              <TableHead>{t('components.vendorWebSessions.actions')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sessions.map((s) => (
              <Fragment key={s.id}>
                <TableRow>
                  <TableCell className="font-medium">{s.user}</TableCell>
                  <TableCell>{time(s.started_at)}</TableCell>
                  <TableCell>{time(s.last_active_at)}</TableCell>
                  <TableCell>{s.client_ip}</TableCell>
                  <TableCell>
                    <div className="flex gap-2">
                      <Button variant="outline" size="sm" aria-expanded={open === s.id}
                        onClick={() => setOpen(open === s.id ? null : s.id)}>
                        {open === s.id ? <ChevronDown className="h-3 w-3 mr-1" /> : <ChevronRight className="h-3 w-3 mr-1" />}
                        {t('components.vendorWebSessions.requests')}
                      </Button>
                      <Button variant="destructive" size="sm" disabled={end.isPending} onClick={() => end.mutate(s.id)}>
                        <Square className="h-3 w-3 mr-1" />{t('components.vendorWebSessions.end')}
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
                {open === s.id && (
                  <TableRow>
                    <TableCell colSpan={5}>
                      {s.recent_requests.length === 0 ? (
                        <p className="text-sm text-muted-foreground">{t('components.vendorWebSessions.noRequests')}</p>
                      ) : (
                        <ul className="space-y-1 font-mono text-xs">
                          {s.recent_requests.map((r, i) => (
                            <li key={`${r.at}-${i}`} className="break-all">
                              {time(r.at)} · {r.application} · {r.method} {r.path} · {r.status ?? '—'} · {r.client_ip}
                            </li>
                          ))}
                        </ul>
                      )}
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  )
}
