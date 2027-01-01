import { useState } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  ArrowLeft,
  CheckCircle,
  XCircle,
  Clock,
  User,
  Flag,
  Play,
  CheckCheck,
  MessageSquare,
} from 'lucide-react'
import { Button } from '../components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Badge } from '../components/ui/badge'
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/table'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from '../components/ui/dialog'
import { Textarea } from '../components/ui/textarea'
import { Label } from '../components/ui/label'
import { api } from '../lib/api'
import { apiErrorMessage } from '../lib/api-error'
import { QueryError } from '../components/query-error'
import { useToast } from '../hooks/use-toast'

interface AccessReview {
  id: string
  name: string
  description: string
  type: string
  status: string
  reviewer_id: string
  start_date: string
  end_date: string
  created_at: string
  completed_at: string | null
  total_items: number
  reviewed_items: number
}

interface ReviewItem {
  id: string
  review_id: string
  user_id: string
  resource_type: string
  resource_id: string
  resource_name: string
  decision: string
  decided_by: string
  decided_at: string | null
  comments: string
}

interface BatchResult {
  count: number
  refused?: string[]
  refused_reason?: string
}

const decisionIcons: Record<string, React.ReactNode> = {
  pending: <Clock className="h-4 w-4 text-yellow-600" />,
  approved: <CheckCircle className="h-4 w-4 text-green-600" />,
  revoked: <XCircle className="h-4 w-4 text-red-600" />,
  flagged: <Flag className="h-4 w-4 text-orange-600" />,
}

const decisionColors: Record<string, string> = {
  pending: 'bg-yellow-100 text-yellow-800',
  approved: 'bg-green-100 text-green-800',
  revoked: 'bg-red-100 text-red-800',
  flagged: 'bg-orange-100 text-orange-800',
}

const statusColors: Record<string, string> = {
  pending: 'bg-yellow-100 text-yellow-800',
  in_progress: 'bg-blue-100 text-blue-800',
  completed: 'bg-green-100 text-green-800',
  expired: 'bg-red-100 text-red-800',
  canceled: 'bg-muted text-foreground',
}

const PAGE_SIZE = 50

// One page of a review's items, and how many items match in all. total is
// undefined when the service did not say, so nothing is taken as complete.
async function getItems(id: string | undefined, decision: string, offset: number, limit: number) {
  const params = new URLSearchParams({ offset: String(offset), limit: String(limit) })
  if (decision) params.set('decision', decision)
  const { data, headers } = await api.getWithHeaders<ReviewItem[]>(`/api/v1/governance/reviews/${id}/items?${params}`)
  const total = headers['x-total-count']
  return { items: data ?? [], total: total === undefined ? undefined : Number(total) }
}

export function ReviewDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const { t } = useTranslation()
  const [selectedItems, setSelectedItems] = useState<string[]>([])
  const [decisionModal, setDecisionModal] = useState(false)
  const [batchDecision, setBatchDecision] = useState<'approved' | 'revoked' | 'flagged'>('approved')
  const [comments, setComments] = useState('')
  const [filter, setFilter] = useState<string>('')
  const [page, setPage] = useState(0)

  const { data: review, isLoading: reviewLoading, isError: reviewError, error: reviewErrorObj } = useQuery({
    queryKey: ['review', id],
    queryFn: () => api.get<AccessReview>(`/api/v1/governance/reviews/${id}`),
  })

  const { data: itemsPage, isLoading: itemsLoading } = useQuery({
    queryKey: ['review-items', id, filter, page],
    queryFn: () => getItems(id, filter, page * PAGE_SIZE, PAGE_SIZE),
    enabled: !!id,
  })
  const items = itemsPage?.items

  // The whole review's counts, whatever page and filter are shown.
  const { data: counts } = useQuery({
    queryKey: ['review-items', id, 'counts'],
    queryFn: async () => {
      const [all, pending] = await Promise.all([getItems(id, '', 0, 1), getItems(id, 'pending', 0, 1)])
      return { total: all.total, pending: pending.total }
    },
    enabled: !!id,
  })

  const matching = itemsPage?.total ?? 0
  const lastPage = Math.max(0, Math.ceil(matching / PAGE_SIZE) - 1)
  const goToPage = (next: number) => {
    setPage(next)
    setSelectedItems([])
  }
  // Deciding items under a filter can empty the page being shown.
  if (itemsPage && page > lastPage) setPage(lastPage)

  const startReviewMutation = useMutation({
    mutationFn: () => api.patch(`/api/v1/governance/reviews/${id}/status`, { status: 'in_progress' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['review', id] })
      queryClient.invalidateQueries({ queryKey: ['review-items', id] })
      toast({
        title: t('pages.reviewDetail.toasts.startedTitle'),
        description: t('pages.reviewDetail.toasts.startedDesc'),
        variant: 'success',
      })
    },
    onError: (error: Error) => {
      toast({
        title: t('common.error'),
        description: t('pages.reviewDetail.toasts.startFailed', { message: error.message }),
        variant: 'destructive',
      })
    },
  })

  const completeReviewMutation = useMutation({
    mutationFn: () => api.patch(`/api/v1/governance/reviews/${id}/status`, { status: 'completed' }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['review', id] })
      toast({
        title: t('pages.reviewDetail.toasts.completedTitle'),
        description: t('pages.reviewDetail.toasts.completedDesc'),
        variant: 'success',
      })
    },
    onError: (error: Error) => {
      toast({
        title: t('common.error'),
        description: t('pages.reviewDetail.toasts.completeFailed', { message: error.message }),
        variant: 'destructive',
      })
    },
  })

  const singleDecisionMutation = useMutation({
    mutationFn: ({ itemId, decision, comments }: { itemId: string; decision: string; comments: string }) =>
      api.post(`/api/v1/governance/reviews/${id}/items/${itemId}/decision`, { decision, comments }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['review-items', id] })
      queryClient.invalidateQueries({ queryKey: ['review', id] })
      toast({
        title: t('pages.reviewDetail.toasts.decisionTitle'),
        description: t('pages.reviewDetail.toasts.decisionDesc'),
        variant: 'success',
      })
    },
    onError: (error: Error) => {
      toast({
        title: t('common.error'),
        description: t('pages.reviewDetail.toasts.decisionFailed', { message: apiErrorMessage(error) }),
        variant: 'destructive',
      })
    },
  })

  const batchDecisionMutation = useMutation({
    mutationFn: ({ itemIds, decision, comments }: { itemIds: string[]; decision: string; comments: string }) =>
      api.post<BatchResult>(`/api/v1/governance/reviews/${id}/items/batch-decision`, {
        item_ids: itemIds,
        decision,
        comments,
      }),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['review-items', id] })
      queryClient.invalidateQueries({ queryKey: ['review', id] })
      setSelectedItems([])
      setDecisionModal(false)
      setComments('')
      // The service leaves some items undecided, the caller's own, and says why.
      const refused = result?.refused?.length ?? 0
      toast({
        title: t('pages.reviewDetail.toasts.batchTitle'),
        description: refused
          ? t('pages.reviewDetail.toasts.batchRefused', { recorded: result.count, refused, reason: result.refused_reason })
          : t('pages.reviewDetail.toasts.batchDesc', { count: selectedItems.length }),
        variant: refused ? 'destructive' : 'success',
      })
    },
    onError: (error: Error) => {
      toast({
        title: t('common.error'),
        description: t('pages.reviewDetail.toasts.batchFailed', { message: apiErrorMessage(error) }),
        variant: 'destructive',
      })
    },
  })

  const handleSelectAll = () => {
    if (selectedItems.length === pendingItems.length) {
      setSelectedItems([])
    } else {
      setSelectedItems(pendingItems.map(item => item.id))
    }
  }

  const handleSelectItem = (itemId: string) => {
    setSelectedItems(prev =>
      prev.includes(itemId)
        ? prev.filter(id => id !== itemId)
        : [...prev, itemId]
    )
  }

  const handleQuickDecision = (itemId: string, decision: string) => {
    singleDecisionMutation.mutate({ itemId, decision, comments: '' })
  }

  const handleBatchDecision = () => {
    batchDecisionMutation.mutate({
      itemIds: selectedItems,
      decision: batchDecision,
      comments,
    })
  }

  const formatDate = (dateStr: string) => {
    return new Date(dateStr).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    })
  }

  const pendingItems = items?.filter(item => item.decision === 'pending') || []
  // The service takes a decision only on a review in progress.
  const decidable = review?.status === 'in_progress'
  const totalItems = counts?.total ?? 0
  const pendingTotal = counts?.pending ?? 0
  const reviewedCount = totalItems - pendingTotal
  // The service refuses to complete a review with an undecided item.
  const completable = counts?.total !== undefined && counts.pending === 0 && counts.total > 0
  const progress = totalItems > 0 ? Math.round((reviewedCount / totalItems) * 100) : 0

  if (reviewLoading) {
    return <div className="p-8 text-center">{t('pages.reviewDetail.loading')}</div>
  }

  if (reviewError) {
    return <QueryError error={reviewErrorObj} resource={t('pages.reviewDetail.resourceName')} />
  }

  if (!review) {
    return <div className="p-8 text-center">{t('pages.reviewDetail.notFound')}</div>
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <Button variant="ghost" size="icon" onClick={() => navigate('/access-reviews')}>
          <ArrowLeft className="h-5 w-5" />
        </Button>
        <div className="flex-1">
          <h1 className="text-3xl font-bold tracking-tight">{review.name}</h1>
          <p className="text-muted-foreground">{review.description || t('pages.reviewDetail.noDescription')}</p>
        </div>
        <div className="flex items-center gap-2">
          {review.status === 'pending' && (
            <Button onClick={() => startReviewMutation.mutate()} disabled={startReviewMutation.isPending}>
              <Play className="mr-2 h-4 w-4" />
              {startReviewMutation.isPending ? t('pages.reviewDetail.starting') : t('pages.reviewDetail.start')}
            </Button>
          )}
          {review.status === 'in_progress' && completable && (
            <Button onClick={() => completeReviewMutation.mutate()} disabled={completeReviewMutation.isPending}>
              <CheckCheck className="mr-2 h-4 w-4" />
              {completeReviewMutation.isPending ? t('pages.reviewDetail.completing') : t('pages.reviewDetail.complete')}
            </Button>
          )}
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">{t('pages.reviewDetail.cards.status')}</p>
                <span className={`inline-flex items-center px-2 py-1 rounded-full text-xs font-medium mt-1 ${statusColors[review.status]}`}>
                  {review.status.replace('_', ' ')}
                </span>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div>
              <p className="text-sm text-muted-foreground">{t('pages.reviewDetail.cards.period')}</p>
              <p className="font-medium mt-1">{formatDate(review.start_date)}</p>
              <p className="text-sm text-muted-foreground">{t('pages.reviewDetail.cards.periodTo', { date: formatDate(review.end_date) })}</p>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div>
              <p className="text-sm text-muted-foreground">{t('pages.reviewDetail.cards.progress')}</p>
              <p className="text-2xl font-bold mt-1">{reviewedCount}/{totalItems}</p>
              <div className="h-2 bg-muted rounded-full overflow-hidden mt-2">
                <div
                  className="h-full bg-indigo-600 rounded-full transition-all"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div>
              <p className="text-sm text-muted-foreground">{t('pages.reviewDetail.cards.pendingItems')}</p>
              <p className="text-2xl font-bold mt-1 text-yellow-600">{pendingTotal}</p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Batch Action Bar */}
      {selectedItems.length > 0 && (
        <div className="bg-indigo-50 border border-indigo-200 rounded-lg p-4 flex items-center justify-between">
          <p className="text-indigo-700 font-medium">
            {t('pages.reviewDetail.selected', { count: selectedItems.length })}
          </p>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setBatchDecision('approved')
                setDecisionModal(true)
              }}
              className="border-green-300 text-green-700 hover:bg-green-50"
            >
              <CheckCircle className="mr-2 h-4 w-4" />
              {t('pages.reviewDetail.approveSelected')}
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setBatchDecision('revoked')
                setDecisionModal(true)
              }}
              className="border-red-300 text-red-700 hover:bg-red-50"
            >
              <XCircle className="mr-2 h-4 w-4" />
              {t('pages.reviewDetail.revokeSelected')}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSelectedItems([])}
            >
              {t('pages.reviewDetail.clearSelection')}
            </Button>
          </div>
        </div>
      )}

      {/* Items Table */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle>{t('pages.reviewDetail.itemsTitle')}</CardTitle>
            <div className="flex items-center gap-2">
              <select aria-label={t('pages.reviewDetail.filter.label')}
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value)
                  goToPage(0)
                }}
                className="border rounded-md px-3 py-2 text-sm"
              >
                <option value="">{t('pages.reviewDetail.filter.all')}</option>
                <option value="pending">{t('pages.reviewDetail.filter.pending')}</option>
                <option value="approved">{t('pages.reviewDetail.filter.approved')}</option>
                <option value="revoked">{t('pages.reviewDetail.filter.revoked')}</option>
                <option value="flagged">{t('pages.reviewDetail.filter.flagged')}</option>
              </select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {review.status === 'pending' ? (
            <div className="text-center py-12 text-muted-foreground">
              <Clock className="mx-auto h-12 w-12 text-muted-foreground mb-4" />
              <p>{t('pages.reviewDetail.startPrompt')}</p>
              <Button onClick={() => startReviewMutation.mutate()} className="mt-4" disabled={startReviewMutation.isPending}>
                <Play className="mr-2 h-4 w-4" />
                {t('pages.reviewDetail.start')}
              </Button>
            </div>
          ) : itemsLoading ? (
            <div className="text-center py-8">{t('pages.reviewDetail.loadingItems')}</div>
          ) : items?.length === 0 ? (
            <div className="text-center py-8 text-muted-foreground">{t('pages.reviewDetail.noItems')}</div>
          ) : (
            <div className="rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow className="border-b bg-muted">
                    <TableHead className="p-3 text-left w-10">
                      <input
                        type="checkbox"
                        checked={selectedItems.length === pendingItems.length && pendingItems.length > 0}
                        onChange={handleSelectAll}
                        disabled={!decidable || pendingItems.length === 0}
                        className="h-4 w-4"
                      />
                    </TableHead>
                    <TableHead className="p-3 text-left text-sm font-medium">{t('pages.reviewDetail.table.user')}</TableHead>
                    <TableHead className="p-3 text-left text-sm font-medium">{t('pages.reviewDetail.table.resource')}</TableHead>
                    <TableHead className="p-3 text-left text-sm font-medium">{t('pages.reviewDetail.table.type')}</TableHead>
                    <TableHead className="p-3 text-left text-sm font-medium">{t('pages.reviewDetail.table.decision')}</TableHead>
                    <TableHead className="p-3 text-right text-sm font-medium">{t('pages.reviewDetail.table.actions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items?.map((item) => (
                    <TableRow key={item.id} className="border-b hover:bg-muted">
                      <TableCell className="p-3">
                        <input
                          type="checkbox"
                          checked={selectedItems.includes(item.id)}
                          onChange={() => handleSelectItem(item.id)}
                          disabled={!decidable || item.decision !== 'pending'}
                          className="h-4 w-4"
                        />
                      </TableCell>
                      <TableCell className="p-3">
                        <div className="flex items-center gap-3">
                          <div className="h-8 w-8 rounded-full bg-muted flex items-center justify-center">
                            <User className="h-4 w-4 text-muted-foreground" />
                          </div>
                          <span className="text-sm truncate max-w-[150px]" title={item.user_id}>
                            {item.user_id.substring(0, 8)}...
                          </span>
                        </div>
                      </TableCell>
                      <TableCell className="p-3">
                        <p className="font-medium">{item.resource_name || item.resource_id}</p>
                      </TableCell>
                      <TableCell className="p-3">
                        <Badge variant="outline">{item.resource_type}</Badge>
                      </TableCell>
                      <TableCell className="p-3">
                        <span className={`inline-flex items-center gap-1 px-2 py-1 rounded-full text-xs font-medium ${decisionColors[item.decision]}`}>
                          {decisionIcons[item.decision]}
                          {review.status === 'expired' && item.decision === 'pending'
                            ? t('pages.reviewDetail.notDecided')
                            : item.decision}
                        </span>
                      </TableCell>
                      <TableCell className="p-3 text-right">
                        {decidable && item.decision === 'pending' ? (
                          <div className="flex justify-end gap-1">
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleQuickDecision(item.id, 'approved')}
                              className="text-green-600 hover:text-green-700 hover:bg-green-50"
                              disabled={singleDecisionMutation.isPending}
                            >
                              <CheckCircle className="h-4 w-4" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleQuickDecision(item.id, 'revoked')}
                              className="text-red-600 hover:text-red-700 hover:bg-red-50"
                              disabled={singleDecisionMutation.isPending}
                            >
                              <XCircle className="h-4 w-4" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleQuickDecision(item.id, 'flagged')}
                              className="text-orange-600 hover:text-orange-700 hover:bg-orange-50"
                              disabled={singleDecisionMutation.isPending}
                            >
                              <Flag className="h-4 w-4" />
                            </Button>
                          </div>
                        ) : (
                          <span className="text-sm text-muted-foreground">
                            {item.decided_at ? formatDate(item.decided_at) : '-'}
                          </span>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {matching > PAGE_SIZE && (
            <div className="flex items-center justify-end gap-2 pt-4">
              <span className="text-sm text-muted-foreground">
                {t('pages.reviewDetail.pager.range', {
                  from: page * PAGE_SIZE + 1,
                  to: Math.min((page + 1) * PAGE_SIZE, matching),
                  total: matching,
                })}
              </span>
              <Button variant="outline" size="sm" onClick={() => goToPage(page - 1)} disabled={page === 0}>
                {t('pages.reviewDetail.pager.previous')}
              </Button>
              <Button variant="outline" size="sm" onClick={() => goToPage(page + 1)} disabled={page >= lastPage}>
                {t('pages.reviewDetail.pager.next')}
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Batch Decision Modal */}
      <Dialog open={decisionModal} onOpenChange={setDecisionModal}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {t('pages.reviewDetail.batch.title', {
                action: t(`pages.reviewDetail.batch.actions.${batchDecision}`),
                count: selectedItems.length,
              })}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="comments">{t('pages.reviewDetail.batch.comments')}</Label>
              <div className="flex items-start gap-2">
                <MessageSquare className="h-5 w-5 text-muted-foreground mt-2" />
                <Textarea
                  id="comments"
                  value={comments}
                  onChange={(e) => setComments(e.target.value)}
                  placeholder={t('pages.reviewDetail.batch.commentsPlaceholder')}
                  rows={3}
                  className="flex-1"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-4">
              <Button
                variant="outline"
                onClick={() => {
                  setDecisionModal(false)
                  setComments('')
                }}
                disabled={batchDecisionMutation.isPending}
              >
                {t('common.cancel')}
              </Button>
              <Button
                onClick={handleBatchDecision}
                disabled={batchDecisionMutation.isPending}
                className={
                  batchDecision === 'approved'
                    ? 'bg-green-600 hover:bg-green-700'
                    : batchDecision === 'revoked'
                    ? 'bg-red-600 hover:bg-red-700'
                    : 'bg-orange-600 hover:bg-orange-700'
                }
              >
                {batchDecisionMutation.isPending
                  ? t('pages.reviewDetail.batch.processing')
                  : t('pages.reviewDetail.batch.title', {
                      action: t(`pages.reviewDetail.batch.actions.${batchDecision}`),
                      count: selectedItems.length,
                    })}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  )
}
