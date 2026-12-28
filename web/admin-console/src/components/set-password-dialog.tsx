import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { api } from '../lib/api'
import { apiErrorMessage } from '../lib/api-error'
import { useToast } from '../hooks/use-toast'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from './ui/dialog'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Label } from './ui/label'

/** Gives an account a temporary password: the person changes it when they sign in. */
export function SetPasswordDialog({ user, onClose }: { user: { id: string; username: string }; onClose: () => void }) {
  const { t } = useTranslation()
  const { toast } = useToast()
  const [password, setPassword] = useState('')
  const save = useMutation({
    mutationFn: () => api.post(`/api/v1/identity/users/${user.id}/set-password`, { password, temporary: true }),
    onSuccess: () => {
      toast({ title: t('components.setPassword.done', { name: user.username }), variant: 'success' })
      onClose()
    },
  })
  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t('components.setPassword.title', { name: user.username })}</DialogTitle>
          <DialogDescription>{t('components.setPassword.description')}</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <div className="space-y-2">
            <Label htmlFor="set-password">{t('components.setPassword.label')}</Label>
            <Input
              id="set-password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            {save.isError && <p role="alert" className="text-sm text-destructive">{apiErrorMessage(save.error)}</p>}
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" disabled={!password || save.isPending}>{t('components.setPassword.save')}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
