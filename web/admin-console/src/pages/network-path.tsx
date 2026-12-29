import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { Badge } from '../components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/ui/card'
import { Input } from '../components/ui/input'
import { Label } from '../components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '../components/ui/select'
import { QueryGate } from '../components/query-gate'
import { RouterCoverageWarning } from '../components/router-coverage-warning'
import { api } from '../lib/api'

// The path from one device or person to one application — GET
// /api/v1/access/network-path. The service answers with codes; the words and
// what to do about each are here, in the reader's language. "Unknown" is shown
// as unknown: the service could not see that hop, which is not the same as the
// hop working.

export interface PathHop {
  id: string
  status: 'ok' | 'fail' | 'unknown'
  code: string
  count?: number
  total?: number
}

export interface PathResponse {
  application: { id: string; name: string }
  // via: what dials for a person, when it is not their own identity.
  subject: { type: string; id: string; name: string; via?: 'device' | 'access_service'; via_name?: string }
  hops: PathHop[]
  first_failing: string
}

interface Option {
  id: string
  name: string
}

const list = <T,>(v: unknown): T[] => (Array.isArray(v) ? (v as T[]) : [])

function Picker({ label, value, onChange, options, testId }: {
  label: string
  value: string
  onChange: (v: string) => void
  options: Option[]
  testId: string
}) {
  return (
    <div className="space-y-1">
      <Label>{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger aria-label={label} data-testid={testId}>
          <SelectValue placeholder={label} />
        </SelectTrigger>
        <SelectContent>
          {options.map((o) => (
            <SelectItem key={o.id} value={o.id}>
              {o.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  )
}

export function NetworkPathPage() {
  const { t } = useTranslation()
  // A link may name the two ends: ?device= or ?user=, and ?app=.
  const [params] = useSearchParams()
  const [kind, setKind] = useState<'device' | 'user'>(params.get('user') ? 'user' : 'device')
  const [subject, setSubject] = useState(params.get('user') || params.get('device') || '')
  const [search, setSearch] = useState('')
  const [app, setApp] = useState(params.get('app') || '')

  const devices = useQuery({
    queryKey: ['network-path-devices'],
    queryFn: async () =>
      list<{ agent_id: string; hostname?: string }>(await api.get<unknown>('/api/v1/access/agents')).map((a) => ({
        id: a.agent_id,
        name: a.hostname || a.agent_id,
      })),
    enabled: kind === 'device',
  })
  const users = useQuery({
    queryKey: ['network-path-users', search],
    queryFn: async () => {
      const params = new URLSearchParams({ limit: '50' })
      if (search) params.set('search', search)
      return list<{ id: string; userName?: string; username?: string }>(
        await api.get<unknown>(`/api/v1/identity/users?${params.toString()}`),
      ).map((u) => ({ id: u.id, name: u.userName || u.username || u.id }))
    },
    enabled: kind === 'user',
  })
  const apps = useQuery({
    queryKey: ['network-path-apps'],
    // The list answers one application without a limit, and 100 at most.
    queryFn: async () => {
      const all: Option[] = []
      for (;;) {
        const page = list<Option>(await api.get<unknown>(`/api/v1/applications?limit=100&offset=${all.length}`))
        all.push(...page)
        if (page.length < 100) return all
      }
    },
  })
  const trace = useQuery({
    queryKey: ['network-path', kind, subject, app],
    queryFn: () =>
      api.get<PathResponse>(
        `/api/v1/access/network-path?app=${encodeURIComponent(app)}&${kind}=${encodeURIComponent(subject)}`,
      ),
    enabled: !!subject && !!app,
  })

  const summary = (data: PathResponse) => {
    if (data.first_failing) {
      return t('pages.networkPath.summary.failing', { hop: t(`pages.networkPath.hops.${data.first_failing}`) })
    }
    const unknown = data.hops.filter((h) => h.status === 'unknown').length
    return unknown > 0 ? t('pages.networkPath.summary.unknown', { n: unknown }) : t('pages.networkPath.summary.ok')
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">{t('pages.networkPath.title')}</h1>
        <p className="text-muted-foreground">{t('pages.networkPath.subtitle')}</p>
      </div>

      <RouterCoverageWarning />

      <Card>
        <CardHeader>
          <CardTitle>{t('pages.networkPath.pick.title')}</CardTitle>
          <CardDescription>{t('pages.networkPath.pick.description')}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4 md:grid-cols-3">
          <Picker
            label={t('pages.networkPath.pick.kind')}
            testId="path-kind"
            value={kind}
            onChange={(v) => {
              setKind(v as 'device' | 'user')
              setSubject('')
            }}
            options={[
              { id: 'device', name: t('pages.networkPath.pick.device') },
              { id: 'user', name: t('pages.networkPath.pick.user') },
            ]}
          />
          <div className="space-y-2">
            {kind === 'user' && (
              <Input
                aria-label={t('pages.networkPath.pick.search')}
                placeholder={t('pages.networkPath.pick.search')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            )}
            {kind === 'device' ? (
              <QueryGate query={devices} resource={t('pages.networkPath.pick.device')}>
                {(options) => (
                  <Picker label={t('pages.networkPath.pick.device')} testId="path-subject" value={subject} onChange={setSubject} options={options ?? []} />
                )}
              </QueryGate>
            ) : (
              <QueryGate query={users} resource={t('pages.networkPath.pick.user')}>
                {(options) => (
                  <Picker label={t('pages.networkPath.pick.user')} testId="path-subject" value={subject} onChange={setSubject} options={options ?? []} />
                )}
              </QueryGate>
            )}
          </div>
          <QueryGate query={apps} resource={t('pages.networkPath.pick.app')}>
            {(options) => (
              <Picker label={t('pages.networkPath.pick.app')} testId="path-app" value={app} onChange={setApp} options={options ?? []} />
            )}
          </QueryGate>
        </CardContent>
      </Card>

      <QueryGate query={trace} resource={t('pages.networkPath.resource')}>
        {(data) => data ? (
        <Card>
          <CardHeader>
            <CardTitle data-testid="path-summary">{summary(data)}</CardTitle>
            {data.subject.via && (
              <CardDescription data-testid="path-via">
                {t(`pages.networkPath.via.${data.subject.via}`, { name: data.subject.via_name || '-' })}
              </CardDescription>
            )}
          </CardHeader>
          <CardContent>
            <ol className="space-y-3">
              {data.hops.map((h) => (
                <li
                  key={h.id}
                  data-testid={`path-hop-${h.id}`}
                  className={`rounded-md border p-3 ${h.id === data.first_failing ? 'border-destructive' : ''}`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant={h.status === 'ok' ? 'default' : h.status === 'fail' ? 'destructive' : 'secondary'}>
                      {t(`pages.networkPath.status.${h.status}`)}
                    </Badge>
                    <span className="font-medium">{t(`pages.networkPath.hops.${h.id}`)}</span>
                  </div>
                  <p className="mt-1 text-sm">
                    {t(`pages.networkPath.codes.${h.code}.is`, { n: h.count, total: h.total })}
                  </p>
                  {h.status !== 'ok' && (
                    <p className="mt-1 text-sm text-muted-foreground">
                      {t('pages.networkPath.whatToDo')}: {t(`pages.networkPath.codes.${h.code}.todo`)}
                    </p>
                  )}
                </li>
              ))}
            </ol>
          </CardContent>
        </Card>
        ) : (
          <p className="text-sm text-muted-foreground">{t('pages.networkPath.pick.hint')}</p>
        )}
      </QueryGate>
    </div>
  )
}
