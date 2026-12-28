import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Trash2, UserPlus } from 'lucide-react'
import { api, type PamEntryGrant } from '../lib/api'
import { useToast } from '../hooks/use-toast'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog'
import { Badge } from './ui/badge'
import { Button } from './ui/button'
import { Checkbox } from './ui/checkbox'
import { Input } from './ui/input'
import { Label } from './ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from './ui/select'

type PrincipalType = 'user' | 'group' | 'role'

const ACTIONS = ['view', 'connect', 'reveal', 'edit'] as const

interface PickerItem {
  id: string
  name: string
}

/** Who may see, open, reveal or change one privileged connection. */
export function PamEntryAccessDialog({
  entry,
  onOpenChange,
}: {
  entry: { id: string; name: string }
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [type, setType] = useState<PrincipalType>('group')
  const [principalId, setPrincipalId] = useState('')
  const [actions, setActions] = useState<string[]>(['view', 'connect'])
  const [until, setUntil] = useState('')
  const grantsKey = ['pam-entry-grants', entry.id]

  const { data: grants, isLoading } = useQuery({
    queryKey: grantsKey,
    queryFn: async () => (await api.pam.listGrants(entry.id)).grants ?? [],
  })
  const { data: groups } = useQuery({
    queryKey: ['groups-for-pam-access'],
    queryFn: async (): Promise<PickerItem[]> => {
      const raw = await api.get<Array<Record<string, unknown>>>('/api/v1/identity/groups')
      return (raw || []).map((g) => ({ id: String(g.id ?? ''), name: String(g.displayName ?? g.name ?? '') }))
    },
  })
  const { data: users } = useQuery({
    queryKey: ['users-for-pam-access'],
    queryFn: async (): Promise<PickerItem[]> => {
      const raw = await api.get<Array<Record<string, unknown>>>('/api/v1/identity/users?limit=200')
      return (raw || []).map((u) => ({ id: String(u.id ?? ''), name: String(u.userName ?? u.username ?? u.email ?? '') }))
    },
  })
  const { data: roles } = useQuery({
    queryKey: ['roles-for-pam-access'],
    queryFn: async (): Promise<PickerItem[]> => {
      const raw = await api.get<Array<Record<string, unknown>>>('/api/v1/identity/roles')
      // A role grant names the role, not its id.
      return (raw || []).map((r) => ({ id: String(r.name ?? ''), name: String(r.name ?? '') }))
    },
  })

  const choices = { user: users, group: groups, role: roles }
  const nameOf = (g: PamEntryGrant) =>
    choices[g.principal_type as PrincipalType]?.find((p) => p.id === g.principal_id)?.name || g.principal_id

  const add = useMutation({
    mutationFn: () =>
      api.pam.addGrant(entry.id, {
        principal_type: type,
        principal_id: principalId,
        actions,
        ...(until ? { expires_at: new Date(until).toISOString() } : {}),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: grantsKey })
      setPrincipalId('')
      toast({ title: t('components.pamEntryAccess.granted'), variant: 'success' })
    },
    onError: (e: Error) =>
      toast({ title: t('components.pamEntryAccess.grantFailed'), description: e.message, variant: 'destructive' }),
  })
  const remove = useMutation({
    mutationFn: (g: PamEntryGrant) => api.pam.removeGrant(entry.id, g.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: grantsKey })
      toast({ title: t('components.pamEntryAccess.removed'), variant: 'success' })
    },
    onError: (e: Error) =>
      toast({ title: t('components.pamEntryAccess.removeFailed'), description: e.message, variant: 'destructive' }),
  })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t('components.pamEntryAccess.title', { name: entry.name })}</DialogTitle>
          <DialogDescription>{t('components.pamEntryAccess.description')}</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            add.mutate()
          }}
        >
          <div className="grid grid-cols-3 gap-2">
            <div className="space-y-1">
              <Label htmlFor="pam-access-type">{t('components.pamEntryAccess.type')}</Label>
              <Select value={type} onValueChange={(v) => { setType(v as PrincipalType); setPrincipalId('') }}>
                <SelectTrigger id="pam-access-type"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {(['group', 'user', 'role'] as const).map((v) => (
                    <SelectItem key={v} value={v}>{t(`components.pamEntryAccess.types.${v}`)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="col-span-2 space-y-1">
              <Label htmlFor="pam-access-principal">{t('components.pamEntryAccess.principal')}</Label>
              <Select value={principalId} onValueChange={setPrincipalId}>
                <SelectTrigger id="pam-access-principal">
                  <SelectValue placeholder={t('components.pamEntryAccess.choose')} />
                </SelectTrigger>
                <SelectContent>
                  {(choices[type] || []).map((p) => (
                    <SelectItem key={p.id} value={p.id}>{p.name || p.id}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">{t('components.pamEntryAccess.permissions')}</legend>
            {ACTIONS.map((a) => (
              <div key={a} className="flex items-start gap-2">
                <Checkbox
                  id={`pam-access-${a}`}
                  checked={actions.includes(a)}
                  onCheckedChange={(on) =>
                    setActions((cur) => (on === true ? [...cur, a] : cur.filter((x) => x !== a)))
                  }
                />
                <Label htmlFor={`pam-access-${a}`} className="font-normal">
                  {t(`components.pamEntryAccess.actions.${a}`)}
                </Label>
              </div>
            ))}
          </fieldset>
          <div className="space-y-1">
            <Label htmlFor="pam-access-until">{t('components.pamEntryAccess.until')}</Label>
            <Input id="pam-access-until" type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} />
          </div>
          <Button type="submit" disabled={!principalId || actions.length === 0 || add.isPending}>
            <UserPlus className="mr-2 h-4 w-4" />
            {t('components.pamEntryAccess.grant')}
          </Button>
        </form>
        <div className="border-t pt-3">
          <p className="mb-2 text-sm font-medium">{t('components.pamEntryAccess.current')}</p>
          {isLoading ? (
            <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
          ) : !grants?.length ? (
            <p className="text-sm text-muted-foreground">{t('components.pamEntryAccess.none')}</p>
          ) : (
            <ul className="space-y-2">
              {grants.map((g) => (
                <li key={g.id} className="flex items-center justify-between gap-2 rounded border p-2 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">{t(`components.pamEntryAccess.types.${g.principal_type}`)}</Badge>
                    {nameOf(g)}
                    <span className="text-muted-foreground">
                      {g.actions.map((a) => t(`components.pamEntryAccess.short.${a}`)).join(', ')}
                      {g.expires_at &&
                        ` · ${t('components.pamEntryAccess.ends', { date: new Date(g.expires_at).toLocaleString() })}`}
                    </span>
                  </span>
                  <Button
                    variant="ghost"
                    size="icon"
                    disabled={remove.isPending}
                    onClick={() => remove.mutate(g)}
                    aria-label={t('components.pamEntryAccess.remove', { name: nameOf(g) })}
                  >
                    <Trash2 className="h-4 w-4 text-destructive" />
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
