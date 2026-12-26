import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertCircle, Loader2 } from 'lucide-react'
import { Button } from './ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card'
import { Input } from './ui/input'
import { Label } from './ui/label'
import { LanguageSwitcher } from './language-switcher'
import { AuthCardFooter } from './auth-card-footer'
import { signInPost } from '../lib/sign-in-client'

interface Props<T> {
  session: string
  /** What was typed on the sign-in form, if this page still has it. */
  currentPassword: string
  /** The answer that ends the sign-in, or says it has to start again. */
  onDone: (result: T) => void
}

// PasswordChangeStep is the last step of a sign-in with a password an
// administrator set: the person chooses one only they know.
export function PasswordChangeStep<T extends { error?: string; error_description?: string }>({
  session,
  currentPassword,
  onDone,
}: Props<T>) {
  const { t } = useTranslation()
  const [current, setCurrent] = useState(currentPassword)
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (next !== confirm) {
      setError(t('login.passwordChange.mismatch'))
      return
    }
    setSubmitting(true)
    try {
      const response = await signInPost('/oauth/login/change-password', {
        password_change_session: session,
        current_password: current,
        new_password: next,
      })
      const data = await response.json()
      // A refused password can be tried again; anything else ends the step.
      if (!response.ok && data.error !== 'login_session_expired') {
        setError(data.error_description || t('login.errors.loginFailed'))
        return
      }
      onDone(data)
    } catch {
      setError(t('login.errors.network'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-linear-to-br from-blue-50 via-indigo-50 to-purple-50">
      <div className="absolute top-4 right-4">
        <LanguageSwitcher />
      </div>
      <Card className="w-full max-w-md shadow-xl">
        <CardHeader>
          <CardTitle className="text-2xl font-bold">{t('login.passwordChange.title')}</CardTitle>
          <CardDescription>{t('login.passwordChange.description')}</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="space-y-4">
            {error && (
              <div role="alert" className="flex items-center gap-2 p-3 bg-red-50 border border-red-200 rounded-md">
                <AlertCircle className="h-4 w-4 text-red-700 shrink-0" />
                <p className="text-sm text-red-700">{error}</p>
              </div>
            )}
            <div className="space-y-2">
              <Label htmlFor="change-current">{t('login.passwordChange.current')}</Label>
              <Input id="change-current" type="password" autoComplete="current-password" required
                value={current} onChange={(e) => setCurrent(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="change-new">{t('login.passwordChange.new')}</Label>
              <Input id="change-new" type="password" autoComplete="new-password" required autoFocus
                value={next} onChange={(e) => setNext(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="change-confirm">{t('login.passwordChange.confirm')}</Label>
              <Input id="change-confirm" type="password" autoComplete="new-password" required
                value={confirm} onChange={(e) => setConfirm(e.target.value)} />
            </div>
            <Button type="submit" className="w-full" size="lg" disabled={submitting}>
              {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {t('login.passwordChange.submit')}
            </Button>
          </form>
        </CardContent>
        <AuthCardFooter />
      </Card>
    </div>
  )
}
