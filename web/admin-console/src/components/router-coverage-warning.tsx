import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { AlertTriangle } from 'lucide-react'
import { QueryError } from './query-error'
import { api } from '../lib/api'

// Applications that depend on one router, or have none — GET
// /api/v1/access/network-path/router-coverage. Such an application stops when
// that router does. An application whose routers could not be read is said to
// be unchecked, not covered.

export interface RouterCoverage {
  applications: Array<{ application_id: string; name: string; routers_online: number }>
  total: number
  unchecked: number
}

export function RouterCoverageWarning() {
  const { t } = useTranslation()
  const coverage = useQuery({
    queryKey: ['router-coverage'],
    queryFn: () => api.get<RouterCoverage>('/api/v1/access/network-path/router-coverage'),
  })

  if (coverage.isError) {
    return <QueryError error={coverage.error} resource={t('pages.networkPath.coverage.resource')} />
  }
  const apps = coverage.data?.applications ?? []
  const unchecked = coverage.data?.unchecked ?? 0
  if (apps.length === 0 && unchecked === 0) return null

  return (
    <div
      role="alert"
      data-testid="router-coverage-warning"
      className="flex gap-3 rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="space-y-1">
        {apps.length > 0 && (
          <>
            <p className="font-medium">{t('pages.networkPath.coverage.title')}</p>
            <ul className="list-disc pl-5">
              {apps.map((a) => (
                <li key={a.application_id}>
                  {a.name}:{' '}
                  {a.routers_online === 0 ? t('pages.networkPath.coverage.none') : t('pages.networkPath.coverage.one')}
                </li>
              ))}
            </ul>
            <p>{t('pages.networkPath.coverage.advice')}</p>
          </>
        )}
        {unchecked > 0 && <p>{t('pages.networkPath.coverage.unchecked', { n: unchecked })}</p>}
      </div>
    </div>
  )
}
