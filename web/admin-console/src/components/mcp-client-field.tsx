import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { api } from '../lib/api'
import { useToast } from '../hooks/use-toast'

/**
 * The OAuth client an AI agent allows to use OpenIDX's MCP endpoint for this
 * organization's people. With none named, no outside client may. The client
 * id is shown as text: it is a wire value a developer registered.
 */
const OPERATE_READ = 'operate:read'
const OPERATE_PROPOSE = 'operate:propose'

export function McpClientField({ agentId, current, scopes = [] }: { agentId: string; current: string | null; scopes?: string[] }) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState('')
  const save = useMutation({
    mutationFn: (value: string) => api.put(`/api/v1/ai-agents/${agentId}`, { oauth_client_id: value }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-agent', agentId] })
      queryClient.invalidateQueries({ queryKey: ['ai-agents'] })
      setDraft('')
      toast({ title: t('pages.aiAgents.mcp.saved') })
    },
    onError: () => toast({ title: t('pages.aiAgents.mcp.failed'), variant: 'destructive' }),
  })
  const typed = draft.trim()
  const saveScopes = useMutation({
    mutationFn: (next: string[]) => api.put(`/api/v1/ai-agents/${agentId}`, { allowed_scopes: next }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ai-agent', agentId] })
      queryClient.invalidateQueries({ queryKey: ['ai-agents'] })
      toast({ title: t('pages.aiAgents.mcp.saved') })
    },
    onError: () => toast({ title: t('pages.aiAgents.mcp.scopesFailed'), variant: 'destructive' }),
  })
  const canRead = scopes.includes(OPERATE_READ)
  const canPropose = scopes.includes(OPERATE_PROPOSE)
  // Proposing builds on reading: turning reading off takes both back.
  const setScope = (scope: string, on: boolean) => {
    let next = scopes.filter((s) => s !== scope)
    if (on) next = [...next, scope]
    if (scope === OPERATE_READ && !on) next = next.filter((s) => s !== OPERATE_PROPOSE)
    saveScopes.mutate(next)
  }

  return (
    <div>
      <p className="text-sm font-medium">{t('pages.aiAgents.mcp.title')}</p>
      <p className="text-xs text-muted-foreground mb-2">{t('pages.aiAgents.mcp.help')}</p>
      {current ? (
        <div className="flex items-center gap-2">
          <span className="font-mono text-sm">{current}</span>
          <Button size="sm" variant="outline" disabled={save.isPending} onClick={() => save.mutate('')}>
            {t('pages.aiAgents.mcp.stop')}
          </Button>
        </div>
      ) : null}
      {current && (
        <div className="mt-3 space-y-1">
          <p className="text-xs text-muted-foreground">{t('pages.aiAgents.mcp.operatorHelp')}</p>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={canRead} disabled={saveScopes.isPending}
              onChange={(e) => setScope(OPERATE_READ, e.target.checked)} />
            {t('pages.aiAgents.mcp.operateRead')}
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={canPropose} disabled={!canRead || saveScopes.isPending}
              onChange={(e) => setScope(OPERATE_PROPOSE, e.target.checked)} />
            {t('pages.aiAgents.mcp.operatePropose')}
          </label>
        </div>
      )}
      {current ? null : (
        <>
          <p className="text-sm text-muted-foreground mb-2">{t('pages.aiAgents.mcp.none')}</p>
          <div className="flex items-center gap-2">
            <Input
              className="max-w-xs"
              aria-label={t('pages.aiAgents.mcp.label')}
              placeholder={t('pages.aiAgents.mcp.placeholder')}
              maxLength={255}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <Button size="sm" disabled={!typed || save.isPending} onClick={() => save.mutate(typed)}>
              {t('pages.aiAgents.mcp.allow')}
            </Button>
          </div>
        </>
      )}
    </div>
  )
}
