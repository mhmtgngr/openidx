import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Pencil, Terminal, Trash2 } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Badge } from './ui/badge'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Label } from './ui/label'
import { Switch } from './ui/switch'
import { LoadingSpinner } from './ui/loading-spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogFooter,
  AlertDialogHeader, AlertDialogTitle,
} from './ui/alert-dialog'
import { useToast } from '../hooks/use-toast'
import { api, SshCommandRule, SshCommandRuleInput } from '../lib/api'

// The organization's SSH command rules (GET/POST/PUT/DELETE
// /api/v1/access/pam/command-rules) and a box that asks the server's own
// matcher what a command would get.

const EMPTY: SshCommandRuleInput = {
  name: '', scope_type: 'all', scope_value: '', subject_type: '', subject_value: '',
  match_type: 'prefix', pattern: '', action: 'block', priority: 100, enabled: true,
}

const SELECT = 'h-10 w-full rounded-md border border-input bg-background px-3 text-sm'

type Failure = { response?: { data?: { error?: string } } }
const errorText = (err: unknown, fallback: string) => (err as Failure)?.response?.data?.error || fallback

export function SshCommandRulesCard() {
  const { t } = useTranslation()
  const { toast } = useToast()
  const qc = useQueryClient()
  const { data, isLoading, isError } = useQuery({
    queryKey: ['pam-command-rules'],
    queryFn: () => api.pam.listCommandRules(),
  })
  // The rule being written: null when the form is closed, id empty for a new one.
  const [form, setForm] = useState<(SshCommandRuleInput & { id: string }) | null>(null)
  const [removing, setRemoving] = useState<SshCommandRule | null>(null)
  const [command, setCommand] = useState('')
  const [entryID, setEntryID] = useState('')

  const entries = useQuery({ queryKey: ['pam-entries', 'ssh'], queryFn: () => api.pam.listEntries({ type: 'ssh' }) })
  const folders = useQuery({
    queryKey: ['pam-folders'],
    enabled: form?.scope_type === 'folder',
    queryFn: () => api.pam.listFolders(),
  })
  const groups = useQuery({
    queryKey: ['groups', 'command-rules'],
    enabled: form?.subject_type === 'group',
    queryFn: () => api.get<{ id: string; name?: string; displayName?: string }[]>('/api/v1/identity/groups?limit=200'),
  })

  const done = (key: string) => () => {
    qc.invalidateQueries({ queryKey: ['pam-command-rules'] })
    setForm(null)
    toast({ title: t(key) })
  }
  const save = useMutation({
    mutationFn: ({ id, ...rule }: SshCommandRuleInput & { id: string }) =>
      id ? api.pam.updateCommandRule(id, rule) : api.pam.createCommandRule(rule),
    onSuccess: done('pages.sshCommandRules.saved'),
    onError: (err) => toast({ title: errorText(err, t('pages.sshCommandRules.saveFailed')), variant: 'destructive' }),
  })
  const remove = useMutation({
    mutationFn: (id: string) => api.pam.deleteCommandRule(id),
    onSuccess: done('pages.sshCommandRules.deleted'),
    onError: (err) => toast({ title: errorText(err, t('pages.sshCommandRules.saveFailed')), variant: 'destructive' }),
  })
  const test = useMutation({
    mutationFn: () => api.pam.testCommandRules({ command, entry_id: entryID || undefined }),
    onError: (err) => toast({ title: errorText(err, t('pages.sshCommandRules.test.failed')), variant: 'destructive' }),
  })

  const rules = data?.rules ?? []
  const set = (patch: Partial<SshCommandRuleInput>) => setForm((f) => (f ? { ...f, ...patch } : f))
  const paths = ['browser_terminal', 'guacamole', 'guacamole_ziti'] as const
  const result = test.data

  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-base">
          <Terminal className="h-4 w-4" />
          {t('pages.sshCommandRules.title')}
        </CardTitle>
        <CardDescription>{t('pages.sshCommandRules.subtitle')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {isLoading ? (
          <LoadingSpinner />
        ) : isError ? (
          <p role="alert" className="text-sm text-destructive">{t('pages.sshCommandRules.loadFailed')}</p>
        ) : (
          <>
            {data?.enforced_on && (
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-muted-foreground">{t('pages.sshCommandRules.enforcedOn')}</span>
                  {paths.map((p) => (
                    <Badge key={p} variant={data.enforced_on[p] ? 'default' : 'secondary'} data-testid={`enforced-${p}`}>
                      {t(`pages.sshCommandRules.paths.${p}`)}
                      {!data.enforced_on[p] && `: ${t('pages.sshCommandRules.refused')}`}
                    </Badge>
                  ))}
                </div>
                {paths.some((p) => !data.enforced_on[p]) && (
                  <p className="text-xs text-muted-foreground">{t('pages.sshCommandRules.refusedHint')}</p>
                )}
              </div>
            )}

            {rules.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t('pages.sshCommandRules.empty')}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('pages.sshCommandRules.priority')}</TableHead>
                    <TableHead>{t('pages.sshCommandRules.name')}</TableHead>
                    <TableHead>{t('pages.sshCommandRules.pattern')}</TableHead>
                    <TableHead>{t('pages.sshCommandRules.action')}</TableHead>
                    <TableHead>{t('pages.sshCommandRules.scope')}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rules.map((r) => (
                    <TableRow key={r.id}>
                      <TableCell>{r.priority}</TableCell>
                      <TableCell className="font-medium">
                        {r.name}
                        {!r.enabled && (
                          <Badge variant="outline" className="ml-2">{t('pages.sshCommandRules.disabled')}</Badge>
                        )}
                      </TableCell>
                      <TableCell><code className="break-all text-xs">{r.pattern}</code></TableCell>
                      <TableCell>{t(`pages.sshCommandRules.actions.${r.action}`)}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {t(`pages.sshCommandRules.scopes.${r.scope_type}`)}
                        {r.subject_type && ` / ${t(`pages.sshCommandRules.subjects.${r.subject_type}`)}`}
                      </TableCell>
                      <TableCell>
                        <div className="flex justify-end gap-1">
                          <Button
                            variant="ghost" size="sm"
                            aria-label={t('pages.sshCommandRules.editRule', { name: r.name })}
                            onClick={() => setForm({ ...r })}
                          >
                            <Pencil className="h-3 w-3" />
                          </Button>
                          <Button
                            variant="ghost" size="sm"
                            aria-label={t('pages.sshCommandRules.deleteRule', { name: r.name })}
                            onClick={() => setRemoving(r)}
                          >
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}

            {!form && (
              <Button size="sm" onClick={() => setForm({ ...EMPTY, id: '' })}>{t('pages.sshCommandRules.add')}</Button>
            )}
            {form && (
              <form
                className="grid gap-3 rounded-md border p-3 sm:grid-cols-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  save.mutate(form)
                }}
              >
                <div className="space-y-1">
                  <Label htmlFor="scr-name">{t('pages.sshCommandRules.name')}</Label>
                  <Input id="scr-name" required maxLength={120} value={form.name} onChange={(e) => set({ name: e.target.value })} />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="scr-action">{t('pages.sshCommandRules.action')}</Label>
                  <select id="scr-action" className={SELECT} value={form.action}
                    onChange={(e) => set({ action: e.target.value as SshCommandRuleInput['action'] })}>
                    {(['block', 'alert', 'require_approval', 'allow'] as const).map((a) => (
                      <option key={a} value={a}>{t(`pages.sshCommandRules.actions.${a}`)}</option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="scr-match">{t('pages.sshCommandRules.matchType')}</Label>
                  <select id="scr-match" className={SELECT} value={form.match_type}
                    onChange={(e) => set({ match_type: e.target.value as SshCommandRuleInput['match_type'] })}>
                    <option value="prefix">{t('pages.sshCommandRules.matchTypes.prefix')}</option>
                    <option value="regex">{t('pages.sshCommandRules.matchTypes.regex')}</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="scr-pattern">{t('pages.sshCommandRules.pattern')}</Label>
                  <Input id="scr-pattern" required maxLength={300} className="font-mono" value={form.pattern}
                    onChange={(e) => set({ pattern: e.target.value })} />
                  <p className="text-xs text-muted-foreground">{t('pages.sshCommandRules.patternHint')}</p>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="scr-scope">{t('pages.sshCommandRules.scope')}</Label>
                  <select id="scr-scope" className={SELECT} value={form.scope_type}
                    onChange={(e) => set({ scope_type: e.target.value as SshCommandRuleInput['scope_type'], scope_value: '' })}>
                    {(['all', 'entry', 'folder', 'tag'] as const).map((s) => (
                      <option key={s} value={s}>{t(`pages.sshCommandRules.scopes.${s}`)}</option>
                    ))}
                  </select>
                </div>
                {(form.scope_type === 'entry' || form.scope_type === 'folder') && (
                  <div className="space-y-1">
                    <Label htmlFor="scr-scope-value">{t('pages.sshCommandRules.scopeValue')}</Label>
                    <select id="scr-scope-value" required className={SELECT} value={form.scope_value}
                      onChange={(e) => set({ scope_value: e.target.value })}>
                      <option value="">{t('pages.sshCommandRules.choose')}</option>
                      {(form.scope_type === 'entry' ? entries.data?.entries : folders.data?.folders)?.map((o) => (
                        <option key={o.id} value={o.id}>{o.name}</option>
                      ))}
                    </select>
                  </div>
                )}
                {form.scope_type === 'tag' && (
                  <div className="space-y-1">
                    <Label htmlFor="scr-scope-value">{t('pages.sshCommandRules.scopeValue')}</Label>
                    <Input id="scr-scope-value" required value={form.scope_value} onChange={(e) => set({ scope_value: e.target.value })} />
                  </div>
                )}
                <div className="space-y-1">
                  <Label htmlFor="scr-subject">{t('pages.sshCommandRules.subject')}</Label>
                  <select id="scr-subject" className={SELECT} value={form.subject_type}
                    onChange={(e) => set({ subject_type: e.target.value as SshCommandRuleInput['subject_type'], subject_value: '' })}>
                    <option value="">{t('pages.sshCommandRules.subjects.any')}</option>
                    <option value="role">{t('pages.sshCommandRules.subjects.role')}</option>
                    <option value="group">{t('pages.sshCommandRules.subjects.group')}</option>
                  </select>
                </div>
                {form.subject_type === 'role' && (
                  <div className="space-y-1">
                    <Label htmlFor="scr-subject-value">{t('pages.sshCommandRules.roleName')}</Label>
                    <Input id="scr-subject-value" required value={form.subject_value} onChange={(e) => set({ subject_value: e.target.value })} />
                  </div>
                )}
                {form.subject_type === 'group' && (
                  <div className="space-y-1">
                    <Label htmlFor="scr-subject-value">{t('pages.sshCommandRules.group')}</Label>
                    <select id="scr-subject-value" required className={SELECT} value={form.subject_value}
                      onChange={(e) => set({ subject_value: e.target.value })}>
                      <option value="">{t('pages.sshCommandRules.choose')}</option>
                      {(Array.isArray(groups.data) ? groups.data : []).map((g) => (
                        <option key={g.id} value={g.id}>{g.displayName || g.name}</option>
                      ))}
                    </select>
                  </div>
                )}
                <div className="space-y-1">
                  <Label htmlFor="scr-priority">{t('pages.sshCommandRules.priority')}</Label>
                  <Input id="scr-priority" type="number" min={0} max={100000} value={form.priority}
                    onChange={(e) => set({ priority: Math.max(0, parseInt(e.target.value, 10) || 0) })} />
                </div>
                <div className="flex items-center gap-2">
                  <Switch id="scr-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
                  <Label htmlFor="scr-enabled">{t('pages.sshCommandRules.enabled')}</Label>
                </div>
                <div className="flex gap-2 sm:col-span-2">
                  <Button type="submit" size="sm" disabled={save.isPending}>{t('pages.sshCommandRules.save')}</Button>
                  <Button type="button" variant="outline" size="sm" onClick={() => setForm(null)}>
                    {t('pages.sshCommandRules.cancel')}
                  </Button>
                </div>
              </form>
            )}

            <form
              className="space-y-2 border-t pt-3"
              onSubmit={(e) => {
                e.preventDefault()
                test.mutate()
              }}
            >
              <h3 className="text-sm font-medium">{t('pages.sshCommandRules.test.title')}</h3>
              <div className="grid gap-2 sm:grid-cols-[2fr_1fr_auto] sm:items-end">
                <div className="space-y-1">
                  <Label htmlFor="scr-test-command">{t('pages.sshCommandRules.test.command')}</Label>
                  <Input id="scr-test-command" required className="font-mono" value={command}
                    onChange={(e) => { setCommand(e.target.value); test.reset() }} />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="scr-test-entry">{t('pages.sshCommandRules.test.entry')}</Label>
                  <select id="scr-test-entry" className={SELECT} value={entryID}
                    onChange={(e) => { setEntryID(e.target.value); test.reset() }}>
                    <option value="">{t('pages.sshCommandRules.test.anyEntry')}</option>
                    {entries.data?.entries?.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
                  </select>
                </div>
                <Button type="submit" variant="outline" disabled={test.isPending}>{t('pages.sshCommandRules.test.run')}</Button>
              </div>
              <p className="text-xs text-muted-foreground">{t('pages.sshCommandRules.test.hint')}</p>
              {result && (
                <p role="status" className="text-sm">
                  {result.action
                    ? t('pages.sshCommandRules.test.match', {
                        action: t(`pages.sshCommandRules.actions.${result.action}`),
                        rule: result.rule_name,
                        command: result.matched_command,
                        interpolation: { escapeValue: false },
                      })
                    : t('pages.sshCommandRules.test.noMatch')}
                </p>
              )}
            </form>
          </>
        )}
      </CardContent>

      <AlertDialog open={!!removing} onOpenChange={(open) => !open && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('pages.sshCommandRules.confirmDelete', { name: removing?.name })}</AlertDialogTitle>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('pages.sshCommandRules.cancel')}</AlertDialogCancel>
            <AlertDialogAction onClick={() => { if (removing) remove.mutate(removing.id); setRemoving(null) }}>
              {t('pages.sshCommandRules.deleteRule', { name: removing?.name })}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}
