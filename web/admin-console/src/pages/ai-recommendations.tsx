import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { api } from '../lib/api'
import { apiErrorMessage } from '../lib/api-error'
import { useToast } from '../hooks/use-toast'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Badge } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { LoadingSpinner } from '../components/ui/loading-spinner'
import { QueryError } from '../components/query-error'
import { Lightbulb, Sparkles, Check, X, Zap, BarChart3, Shield, Scale, Settings, Bot } from 'lucide-react'

interface Recommendation {
  id: string
  recommendation_type: string
  category: string
  title: string
  description: string
  impact: string
  effort: string
  affected_entities: Array<{ type: string; id?: string; name?: string; count?: number }>
  suggested_action: Record<string, unknown>
  status: string
  dismissed_reason: string
  applied_at: string | null
  created_at: string
}

interface RecommendationStats {
  by_status: Record<string, number>
  pending_by_category: Record<string, number>
  acceptance_rate: number
  total_resolved: number
  total_accepted: number
}

/**
 * The statuses and categories the recommendation engine assigns. Each is
 * rendered in two shapes — title case in the filter and the stat cards,
 * lowercase inside a sentence or on a row — and both shapes resolve off
 * these lists, so the two cannot come to name different sets.
 */
const RECOMMENDATION_STATUSES = ['pending', 'accepted', 'applied', 'dismissed'] as const
const RECOMMENDATION_CATEGORIES = [
  'security',
  'compliance',
  'governance',
  'optimization',
] as const

const impactColors: Record<string, string> = {
  high: 'bg-red-100 text-red-800',
  medium: 'bg-yellow-100 text-yellow-800',
  low: 'bg-blue-100 text-blue-800',
}

const effortColors: Record<string, string> = {
  high: 'bg-orange-100 text-orange-800',
  medium: 'bg-yellow-100 text-yellow-800',
  low: 'bg-green-100 text-green-800',
}

const categoryIcons: Record<string, React.ReactNode> = {
  security: <Shield className="h-4 w-4 text-red-600" />,
  compliance: <Scale className="h-4 w-4 text-primary" />,
  governance: <Settings className="h-4 w-4 text-purple-600" />,
  optimization: <Zap className="h-4 w-4 text-yellow-600" />,
}

export function AIRecommendationsPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const { t } = useTranslation()
  const [categoryFilter, setCategoryFilter] = useState<string>('')
  const [statusFilter, setStatusFilter] = useState<string>('pending')

  const { data: recsData, isLoading, isError, error } = useQuery({
    queryKey: ['ai-recommendations', categoryFilter, statusFilter],
    queryFn: async () => {
      const params = new URLSearchParams()
      if (categoryFilter) params.set('category', categoryFilter)
      if (statusFilter) params.set('status', statusFilter)
      const res = await api.get<{ data: Recommendation[] }>(`/api/v1/recommendations?${params}`)
      return {
        data: (res?.data ?? []).map((r) => ({
          ...r,
          id: r?.id ?? '',
          recommendation_type: r?.recommendation_type ?? '',
          category: r?.category ?? '',
          title: r?.title ?? '',
          description: r?.description ?? '',
          impact: r?.impact ?? '',
          effort: r?.effort ?? '',
          affected_entities: r?.affected_entities ?? [],
          suggested_action: r?.suggested_action ?? {},
          status: r?.status ?? '',
          dismissed_reason: r?.dismissed_reason ?? '',
          applied_at: r?.applied_at ?? null,
          created_at: r?.created_at ?? '',
        })),
      }
    },
  })

  const { data: stats } = useQuery<RecommendationStats>({
    queryKey: ['ai-recommendations-stats'],
    queryFn: async () => {
      const res = await api.get<RecommendationStats>('/api/v1/recommendations/stats')
      return {
        by_status: res?.by_status ?? {},
        pending_by_category: res?.pending_by_category ?? {},
        acceptance_rate: res?.acceptance_rate ?? 0,
        total_resolved: res?.total_resolved ?? 0,
        total_accepted: res?.total_accepted ?? 0,
      }
    },
  })

  const generateMutation = useMutation({
    mutationFn: () => api.post('/api/v1/recommendations/generate', {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations'] })
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations-stats'] })
    },
  })

  const acceptMutation = useMutation({
    mutationFn: (id: string) => api.post(`/api/v1/recommendations/${id}/accept`, {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations'] })
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations-stats'] })
    },
  })

  const dismissMutation = useMutation({
    // The reason is stored on the recommendation for whoever reviews it
    // later, so it is sent as written rather than in the operator's
    // current language.
    mutationFn: (id: string) => api.post(`/api/v1/recommendations/${id}/dismiss`, { reason: 'Not applicable' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations'] })
      queryClient.invalidateQueries({ queryKey: ['ai-recommendations-stats'] })
    },
  })

  // Only two recommendation types have an action behind them; the rest answer
  // 501 with what a human has to do instead. Both halves are shown, because
  // this button used to report "Stale accounts have been disabled" and mark
  // the row applied while disabling nobody.
  const applyMutation = useMutation({
    mutationFn: (id: string) =>
      api.post<{ message: string; applied: boolean }>(`/api/v1/recommendations/${id}/apply`, {}),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['recommendations'] })
      queryClient.invalidateQueries({ queryKey: ['recommendation-stats'] })
      toast({ title: t('pages.aiRecommendations.toast.applied'), description: data.message })
    },
    onError: (err: Error) => {
      toast({
        title: t('pages.aiRecommendations.toast.notApplied'),
        description: apiErrorMessage(err),
        variant: 'destructive',
      })
    },
  })

  if (isLoading) {
    return <div className="flex justify-center py-12"><LoadingSpinner size="lg" /></div>
  }

  if (isError) {
    return <QueryError error={error} resource={t('pages.aiRecommendations.resource')} />
  }

  const recs = recsData?.data || []

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">{t('pages.aiRecommendations.title')}</h1>
          <p className="text-muted-foreground">{t('pages.aiRecommendations.subtitle')}</p>
        </div>
        <Button onClick={() => generateMutation.mutate()} disabled={generateMutation.isPending}>
          <Sparkles className={`h-4 w-4 mr-2 ${generateMutation.isPending ? 'animate-pulse' : ''}`} />
          {generateMutation.isPending
            ? t('pages.aiRecommendations.generating')
            : t('pages.aiRecommendations.generate')}
        </Button>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <Card><CardContent className="pt-4 text-center">
            <Lightbulb className="h-5 w-5 mx-auto mb-1 text-yellow-600" />
            <p className="text-2xl font-bold">{stats.by_status?.pending || 0}</p>
            <p className="text-xs text-muted-foreground">
              {t('pages.aiRecommendations.statusLabels.pending')}
            </p>
          </CardContent></Card>
          <Card><CardContent className="pt-4 text-center">
            <Check className="h-5 w-5 mx-auto mb-1 text-green-600" />
            <p className="text-2xl font-bold">{stats.total_accepted}</p>
            <p className="text-xs text-muted-foreground">
              {t('pages.aiRecommendations.statusLabels.accepted')}
            </p>
          </CardContent></Card>
          <Card><CardContent className="pt-4 text-center">
            <Zap className="h-5 w-5 mx-auto mb-1 text-primary" />
            <p className="text-2xl font-bold">{stats.by_status?.applied || 0}</p>
            <p className="text-xs text-muted-foreground">
              {t('pages.aiRecommendations.statusLabels.applied')}
            </p>
          </CardContent></Card>
          <Card><CardContent className="pt-4 text-center">
            <X className="h-5 w-5 mx-auto mb-1 text-muted-foreground" />
            <p className="text-2xl font-bold">{stats.by_status?.dismissed || 0}</p>
            <p className="text-xs text-muted-foreground">
              {t('pages.aiRecommendations.statusLabels.dismissed')}
            </p>
          </CardContent></Card>
          <Card><CardContent className="pt-4 text-center">
            <BarChart3 className="h-5 w-5 mx-auto mb-1 text-purple-600" />
            <p className="text-2xl font-bold">{typeof stats.acceptance_rate === 'number' ? stats.acceptance_rate.toFixed(0) : 0}%</p>
            <p className="text-xs text-muted-foreground">
              {t('pages.aiRecommendations.acceptanceRate')}
            </p>
          </CardContent></Card>
        </div>
      )}

      {/* Category distribution */}
      {stats?.pending_by_category && Object.keys(stats.pending_by_category).length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('pages.aiRecommendations.pendingByCategory')}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex gap-4">
              {Object.entries(stats.pending_by_category).map(([cat, count]) => (
                <div key={cat} className="flex items-center gap-2 bg-muted rounded-lg px-4 py-2">
                  {categoryIcons[cat] || <Bot className="h-4 w-4" />}
                  <span className="capitalize font-medium">
                    {t(`pages.aiRecommendations.categories.${cat}`, { defaultValue: cat })}
                  </span>
                  <Badge variant="secondary">{count}</Badge>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Filters */}
      <div className="flex gap-3">
        <select aria-label={t('pages.aiRecommendations.statusFilterLabel')} className="border rounded px-3 py-2 text-sm" value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}>
          {RECOMMENDATION_STATUSES.map((s) => (
            <option key={s} value={s}>
              {t(`pages.aiRecommendations.statusLabels.${s}`)}
            </option>
          ))}
          <option value="">{t('pages.aiRecommendations.allStatuses')}</option>
        </select>
        <select aria-label={t('pages.aiRecommendations.categoryFilterLabel')} className="border rounded px-3 py-2 text-sm" value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}>
          <option value="">{t('pages.aiRecommendations.allCategories')}</option>
          {RECOMMENDATION_CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {t(`pages.aiRecommendations.categoryOptions.${c}`)}
            </option>
          ))}
        </select>
      </div>

      {/* Recommendations List */}
      <div className="space-y-4">
        {recs.map((rec) => (
          <Card key={rec.id} className="hover:shadow-md transition-shadow">
            <CardContent className="pt-5">
              <div className="flex items-start justify-between">
                <div className="flex-1">
                  <div className="flex items-center gap-2 mb-2">
                    {categoryIcons[rec.category] || <Lightbulb className="h-4 w-4" />}
                    <span className="capitalize text-sm font-medium text-muted-foreground">
                      {t(`pages.aiRecommendations.categories.${rec.category}`, {
                        defaultValue: rec.category,
                      })}
                    </span>
                    <Badge className={impactColors[rec.impact] || ''}>
                      {t('pages.aiRecommendations.impact', {
                        level: t(`pages.aiRecommendations.levels.${rec.impact}`, {
                          defaultValue: rec.impact,
                        }),
                      })}
                    </Badge>
                    <Badge className={effortColors[rec.effort] || ''}>
                      {t('pages.aiRecommendations.effort', {
                        level: t(`pages.aiRecommendations.levels.${rec.effort}`, {
                          defaultValue: rec.effort,
                        }),
                      })}
                    </Badge>
                    {/* The type is the engine's own name for the rule. */}
                    <Badge variant="outline">{rec.recommendation_type.replace(/_/g, ' ')}</Badge>
                  </div>
                  {/* Title and description are written by the engine. */}
                  <h3 className="font-medium">{rec.title}</h3>
                  <p className="text-sm text-muted-foreground mt-1">{rec.description}</p>

                  {rec.affected_entities?.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {rec.affected_entities.slice(0, 5).map((e, i) => (
                        <Badge key={i} variant="outline" className="text-xs">
                          {e.name ||
                            t('pages.aiRecommendations.entityCount', {
                              count: e.count || 0,
                              type: e.type,
                            })}
                        </Badge>
                      ))}
                      {rec.affected_entities.length > 5 && (
                        <Badge variant="outline" className="text-xs">
                          {t('pages.aiRecommendations.moreEntities', {
                            n: rec.affected_entities.length - 5,
                          })}
                        </Badge>
                      )}
                    </div>
                  )}

                  {rec.applied_at && (
                    <p className="text-xs text-green-600 mt-2">
                      {t('pages.aiRecommendations.appliedOn', {
                        date: new Date(rec.applied_at).toLocaleDateString(),
                      })}
                    </p>
                  )}
                  {rec.dismissed_reason && (
                    <p className="text-xs text-muted-foreground mt-2">
                      {t('pages.aiRecommendations.dismissedReason', {
                        reason: rec.dismissed_reason,
                      })}
                    </p>
                  )}
                </div>

                {rec.status === 'pending' && (
                  <div className="flex gap-2 ml-4">
                    <Button
                      size="sm"
                      onClick={() => applyMutation.mutate(rec.id)}
                      title={t('pages.aiRecommendations.applyHint')}
                    >
                      <Zap className="h-3 w-3 mr-1" />
                      {t('pages.aiRecommendations.apply')}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => acceptMutation.mutate(rec.id)}
                      title={t('pages.aiRecommendations.accept')}
                    >
                      <Check className="h-3 w-3" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => dismissMutation.mutate(rec.id)}
                      title={t('pages.aiRecommendations.dismiss')}
                    >
                      <X className="h-3 w-3" />
                    </Button>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        ))}
        {recs.length === 0 && (
          <Card>
            <CardContent className="py-12 text-center text-muted-foreground">
              <Sparkles className="h-12 w-12 mx-auto mb-3 text-muted-foreground" />
              <p className="font-medium">
                {statusFilter
                  ? t('pages.aiRecommendations.emptyFiltered', {
                      status: t(`pages.aiRecommendations.statuses.${statusFilter}`, {
                        defaultValue: statusFilter,
                      }),
                    })
                  : t('pages.aiRecommendations.empty')}
              </p>
              <p className="text-sm mt-1">
                {t('pages.aiRecommendations.emptyHint', {
                  action: t('pages.aiRecommendations.generate'),
                })}
              </p>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  )
}
